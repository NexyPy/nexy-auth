"""The provider interface of OAuth and OpenID Connect, and PKCE.

An adapter implements OAuthProvider for one provider (GitHub, Google,
Apple, Microsoft, Discord or any OpenID Connect issuer). The core only
depends on this shape, so a provider is added without touching it.

PKCE follows RFC 7636: a verifier of unreserved characters is kept by the
client, and the S256 challenge is sent in the authorization request.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from typing import Protocol

VERIFIER_BYTES = 64
VERIFIER_PATTERN = re.compile(r"[A-Za-z0-9\-._~]{43,128}")
CODE_VERIFIER_COOKIE_NAME = "nexy_auth.code_verifier"


def code_verifier() -> str:
    """Return a fresh PKCE verifier of 86 URL-safe characters."""
    return secrets.token_urlsafe(VERIFIER_BYTES)


def code_challenge(verifier: str) -> str:
    """Return the S256 challenge of a verifier, or refuse a malformed one."""
    if not VERIFIER_PATTERN.fullmatch(verifier):
        raise ValueError("a code verifier has 43 to 128 unreserved characters")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def code_verifier_cookie(verifier: str, max_age_seconds: int, secure: bool = True) -> str:
    """Render the Set-Cookie header that carries the PKCE verifier to the callback."""
    attributes = [
        f"{CODE_VERIFIER_COOKIE_NAME}={verifier}",
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        f"Max-Age={max_age_seconds}",
    ]
    if secure:
        attributes.append("Secure")
    return "; ".join(attributes)


@dataclass(frozen=True, slots=True)
class OAuthIdentity:
    """What a provider tells about a signed-in person."""

    provider: str
    subject: str
    email: str
    email_verified: bool
    name: str | None = None


class OAuthProvider(Protocol):
    """The two calls a provider adapter must serve."""

    name: str

    def authorization_url(self, state: str, code_challenge: str) -> str: ...

    def exchange_code(self, code: str, code_verifier: str) -> OAuthIdentity: ...
