"""The Google provider adapter over OpenID Connect discovery.

Sources: Google's OpenID Connect discovery document at
https://accounts.google.com/.well-known/openid-configuration, fetched on
2026-12-23. It lists the authorization and token endpoints, the JWKS URI
and RS256 as the only ID token signing algorithm, so the adapter follows
the discovery document instead of hard-coding provider URLs.

The ID token is verified before its claims are trusted: signature with
the provider's public keys, then issuer, audience and expiry. A nonce is
not sent because the authorization interface carries only a state; the
single-use state and PKCE still bind the callback to this flow.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlencode

from nexy_auth.errors import ProviderExchangeError
from nexy_auth.oauth import OAuthIdentity
from nexy_auth.ports import Clock, HttpTransport
from nexy_auth.rs256 import b64url_decode, decode_json_object, verify_rs256

DISCOVERY_URL = "https://accounts.google.com/.well-known/openid-configuration"
SCOPES = ("openid", "email", "profile")


class GoogleProvider:
    """Sign in with Google through discovery, token exchange and ID token claims."""

    name = "google"

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        transport: HttpTransport,
        clock: Clock,
        redirect_uri: str | None = None,
    ) -> None:
        self._client_id = client_id
        self._client_secret = client_secret
        self._transport = transport
        self._clock = clock
        self._redirect_uri = redirect_uri
        self._discovery: Mapping[str, object] | None = None

    def authorization_url(self, state: str, code_challenge: str) -> str:
        """Build the Google consent URL from the discovery document."""
        discovery = self._discover()
        endpoint = _required_text(discovery, "authorization_endpoint")
        params = [
            ("client_id", self._client_id),
            ("response_type", "code"),
            ("scope", " ".join(SCOPES)),
            ("state", state),
            ("code_challenge", code_challenge),
            ("code_challenge_method", "S256"),
        ]
        if self._redirect_uri is not None:
            params.append(("redirect_uri", self._redirect_uri))
        return f"{endpoint}?{urlencode(params)}"

    def exchange_code(self, code: str, code_verifier: str) -> OAuthIdentity:
        """Exchange the code and turn the verified ID token claims into an identity."""
        discovery = self._discover()
        token_endpoint = _required_text(discovery, "token_endpoint")
        fields = {
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "code": code,
            "code_verifier": code_verifier,
            "grant_type": "authorization_code",
        }
        if self._redirect_uri is not None:
            fields["redirect_uri"] = self._redirect_uri
        payload = self._transport.post_form(token_endpoint, fields, {"Accept": "application/json"})
        id_token = _text(payload, "id_token")
        if not id_token:
            raise ProviderExchangeError
        claims = self._verified_claims(id_token, discovery)
        return _identity_from_claims(claims)

    def _discover(self) -> Mapping[str, object]:
        """Fetch the discovery document once and reuse it."""
        if self._discovery is None:
            document = self._transport.get_json(DISCOVERY_URL, {"Accept": "application/json"})
            if not isinstance(document, Mapping):
                raise ProviderExchangeError
            self._discovery = document
        return self._discovery

    def _verified_claims(
        self, id_token: str, discovery: Mapping[str, object]
    ) -> Mapping[str, object]:
        """Verify the signature, then the issuer, audience and expiry."""
        header, claims, signature, signing_input = _split_jwt(id_token)
        jwk = self._find_key(_required_text(discovery, "jwks_uri"), _text(header, "kid"))
        modulus, exponent = _rsa_numbers(jwk)
        if not verify_rs256(signing_input, signature, modulus, exponent):
            raise ProviderExchangeError
        _check_claims(claims, _required_text(discovery, "issuer"), self._client_id, self._clock)
        return claims

    def _find_key(self, jwks_uri: str, kid: str) -> Mapping[str, object]:
        """Return the RSA key of the token's kid, or refuse the token."""
        document = self._transport.get_json(jwks_uri, {"Accept": "application/json"})
        keys = document.get("keys") if isinstance(document, Mapping) else None
        for key in keys if isinstance(keys, list) else []:
            if isinstance(key, Mapping) and _text(key, "kid") == kid and _text(key, "kty") == "RSA":
                return key
        raise ProviderExchangeError


def _split_jwt(token: str) -> tuple[Mapping[str, object], Mapping[str, object], bytes, bytes]:
    """Split a compact JWT into its header, claims, signature and signing input."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ProviderExchangeError
    try:
        header = decode_json_object(parts[0])
        claims = decode_json_object(parts[1])
        signature = b64url_decode(parts[2])
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    except ValueError:
        raise ProviderExchangeError from None
    return header, claims, signature, signing_input


def _check_claims(claims: Mapping[str, object], issuer: str, client_id: str, clock: Clock) -> None:
    """Refuse an issuer, audience or expiry that does not match this client."""
    if _text(claims, "iss") != issuer:
        raise ProviderExchangeError
    audience = claims.get("aud")
    if isinstance(audience, str):
        audience_ok = audience == client_id
    elif isinstance(audience, list):
        audience_ok = client_id in audience
    else:
        audience_ok = False
    if not audience_ok:
        raise ProviderExchangeError
    expires = claims.get("exp")
    if not isinstance(expires, (int, float)) or isinstance(expires, bool):
        raise ProviderExchangeError
    if expires <= clock.now().timestamp():
        raise ProviderExchangeError


def _identity_from_claims(claims: Mapping[str, object]) -> OAuthIdentity:
    """Turn verified claims into an identity, refusing a missing subject or email."""
    subject = _text(claims, "sub")
    email = _text(claims, "email")
    if not subject or not email:
        raise ProviderExchangeError
    return OAuthIdentity(
        provider="google",
        subject=subject,
        email=email,
        email_verified=claims.get("email_verified") is True,
        name=_text(claims, "name") or None,
    )


def _rsa_numbers(jwk: Mapping[str, object]) -> tuple[int, int]:
    """Return the modulus and exponent of a JWK, or (0, 0) when unreadable."""
    try:
        modulus = int.from_bytes(b64url_decode(_text(jwk, "n")), "big")
        exponent = int.from_bytes(b64url_decode(_text(jwk, "e")), "big")
    except ValueError:
        return 0, 0
    return modulus, exponent


def _required_text(payload: Mapping[str, object], key: str) -> str:
    """Return a non-empty string field, or refuse the provider answer."""
    value = _text(payload, key)
    if not value:
        raise ProviderExchangeError
    return value


def _text(payload: Mapping[str, object], key: str) -> str:
    """Return a string field, or an empty string when it is not one."""
    value = payload.get(key)
    return value if isinstance(value, str) else ""
