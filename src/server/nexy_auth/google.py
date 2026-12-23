"""The Google provider adapter over OpenID Connect discovery.

Sources: Google's OpenID Connect discovery document at
https://accounts.google.com/.well-known/openid-configuration, fetched on
2026-12-23. It lists the authorization and token endpoints, the JWKS URI
and RS256 as the only ID token signing algorithm, so the adapter follows
the discovery document instead of hard-coding provider URLs. The shared
verification steps live in oidc.py.

A nonce is not sent because the authorization interface carries only a
state; the single-use state and PKCE still bind the callback to this flow.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlencode

from nexy_auth.errors import ProviderExchangeError
from nexy_auth.oauth import OAuthIdentity
from nexy_auth.oidc import required_text, text, verified_claims
from nexy_auth.ports import Clock, HttpTransport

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
        endpoint = required_text(discovery, "authorization_endpoint")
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
        token_endpoint = required_text(discovery, "token_endpoint")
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
        id_token = text(payload, "id_token")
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
        issuer = required_text(discovery, "issuer")
        jwks_uri = required_text(discovery, "jwks_uri")
        return verified_claims(
            self._transport,
            jwks_uri,
            id_token,
            client_id=self._client_id,
            clock=self._clock,
            issuer_ok=lambda claims: text(claims, "iss") == issuer,
        )


def _identity_from_claims(claims: Mapping[str, object]) -> OAuthIdentity:
    """Turn verified claims into an identity, refusing a missing subject or email."""
    subject = text(claims, "sub")
    email = text(claims, "email")
    if not subject or not email:
        raise ProviderExchangeError
    return OAuthIdentity(
        provider="google",
        subject=subject,
        email=email,
        email_verified=claims.get("email_verified") is True,
        name=text(claims, "name") or None,
    )
