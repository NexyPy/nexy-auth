"""The Apple provider adapter.

Sources: Apple's Sign in with Apple documentation and better-auth's
apple provider, read on 2026-12-23. The web flow answers with
response_mode=form_post and response_type="code id_token", the client
secret is an ES256-signed JWT made with the Sign in with Apple key,
and the ID token is signed RS256 under Apple's JWKS. The name Apple
sends in the form_post user payload is not part of the ID token, so
an Apple identity carries no name; the single-use state and PKCE
still bind the callback to this flow.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from urllib.parse import urlencode

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from nexy_auth.errors import ProviderExchangeError
from nexy_auth.oauth import OAuthIdentity
from nexy_auth.oidc import text, verified_claims
from nexy_auth.ports import Clock, HttpTransport
from nexy_auth.rs256 import b64url_encode

AUTHORIZE_URL = "https://appleid.apple.com/auth/authorize"
EXCHANGE_URL = "https://appleid.apple.com/auth/token"
JWKS_URL = "https://appleid.apple.com/auth/keys"
ISSUER = "https://appleid.apple.com"
SCOPES = ("email", "name")
SECRET_LIFETIME_SECONDS = 180 * 24 * 60 * 60


class AppleProvider:
    """Sign in with Apple through an injected transport and a signed client secret."""

    name = "apple"

    def __init__(
        self,
        client_id: str,
        team_id: str,
        key_id: str,
        private_key_pem: str,
        transport: HttpTransport,
        clock: Clock,
        redirect_uri: str | None = None,
    ) -> None:
        self._client_id = client_id
        self._team_id = team_id
        self._key_id = key_id
        self._transport = transport
        self._clock = clock
        self._redirect_uri = redirect_uri
        self._private_key = _load_p256_key(private_key_pem)

    def authorization_url(self, state: str, code_challenge: str) -> str:
        """Build Apple's consent URL for the form_post web flow."""
        params = [
            ("client_id", self._client_id),
            ("response_type", "code id_token"),
            ("response_mode", "form_post"),
            ("scope", " ".join(SCOPES)),
            ("state", state),
            ("code_challenge", code_challenge),
            ("code_challenge_method", "S256"),
        ]
        if self._redirect_uri is not None:
            params.append(("redirect_uri", self._redirect_uri))
        return f"{AUTHORIZE_URL}?{urlencode(params)}"

    def exchange_code(self, code: str, code_verifier: str) -> OAuthIdentity:
        """Exchange the code with the signed secret and verify the ID token."""
        id_token = self._exchange_token(code, code_verifier)
        claims = verified_claims(
            self._transport,
            JWKS_URL,
            id_token,
            client_id=self._client_id,
            clock=self._clock,
            issuer_ok=lambda claims: text(claims, "iss") == ISSUER,
        )
        return _identity_from_claims(claims)

    def _exchange_token(self, code: str, code_verifier: str) -> str:
        """Swap the code for an ID token, authenticating with the signed secret."""
        fields = {
            "client_id": self._client_id,
            "client_secret": self._client_secret_jwt(),
            "code": code,
            "code_verifier": code_verifier,
            "grant_type": "authorization_code",
        }
        if self._redirect_uri is not None:
            fields["redirect_uri"] = self._redirect_uri
        payload = self._transport.post_form(EXCHANGE_URL, fields, {"Accept": "application/json"})
        id_token = text(payload, "id_token")
        if not id_token:
            raise ProviderExchangeError
        return id_token

    def _client_secret_jwt(self) -> str:
        """Sign the ES256 client secret Apple expects, valid for 180 days."""
        now = int(self._clock.now().timestamp())
        header = _segment({"alg": "ES256", "kid": self._key_id, "typ": "JWT"})
        payload = _segment(
            {
                "iss": self._team_id,
                "iat": now,
                "exp": now + SECRET_LIFETIME_SECONDS,
                "aud": ISSUER,
                "sub": self._client_id,
            }
        )
        signing_input = f"{header}.{payload}".encode("ascii")
        der = self._private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r_value, s_value = decode_dss_signature(der)
        size = (self._private_key.curve.key_size + 7) // 8
        raw = r_value.to_bytes(size, "big") + s_value.to_bytes(size, "big")
        return f"{header}.{payload}.{b64url_encode(raw)}"


def _load_p256_key(pem: str) -> ec.EllipticCurvePrivateKey:
    """Load an EC P-256 private key, or refuse any other key at startup."""
    key = load_pem_private_key(pem.encode("utf-8"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("the Apple private key must be an EC P-256 key")
    return key


def _segment(payload: Mapping[str, object]) -> str:
    """Encode one JWT segment as compact JSON in base64url."""
    return b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))


def _identity_from_claims(claims: Mapping[str, object]) -> OAuthIdentity:
    """Turn verified claims into an identity, refusing a missing subject or email."""
    subject = text(claims, "sub")
    email = text(claims, "email")
    if not subject or not email:
        raise ProviderExchangeError
    return OAuthIdentity(
        provider="apple",
        subject=subject,
        email=email,
        email_verified=claims.get("email_verified") in (True, "true"),
        name=None,
    )
