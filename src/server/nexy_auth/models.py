"""Data the authentication domain stores and returns."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

TOKEN_BYTES = 32


def digest_token(value: str) -> str:
    """Return the lookup digest of a session token.

    A token is 32 random bytes, so a fast hash is enough: there is no
    low-entropy secret here that a slow hash would protect.
    """
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True, slots=True)
class SessionToken:
    """A session token: the secret given to the client, and the digest stored."""

    value: str
    digest: str

    @classmethod
    def generate(cls) -> SessionToken:
        value = secrets.token_urlsafe(TOKEN_BYTES)
        return cls(value=value, digest=digest_token(value))

    @classmethod
    def from_value(cls, value: str) -> SessionToken:
        return cls(value=value, digest=digest_token(value))


@dataclass(frozen=True, slots=True)
class Session:
    """One stored session row."""

    id: str
    user_id: str
    token_digest: str
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime
    ip_address: str | None = None
    user_agent: str | None = None


@dataclass(frozen=True, slots=True)
class User:
    """One stored user row, shaped like better-auth's user table."""

    id: str
    name: str
    email: str
    email_verified: bool
    image: str | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class Credential:
    """The hashed password of a user, shaped like a better-auth credential account."""

    id: str
    user_id: str
    password_hash: str


class VerificationPurpose(StrEnum):
    """Why a one-time token was issued."""

    EMAIL_VERIFICATION = "email_verification"
    # An enum member that names a token purpose, not a secret.
    PASSWORD_RESET = "password_reset"  # nosec B105


@dataclass(frozen=True, slots=True)
class VerificationToken:
    """One stored one-time token row."""

    id: str
    user_id: str
    purpose: VerificationPurpose
    token_digest: str
    created_at: datetime
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class OAuthAccount:
    """One provider identity linked to a user, like better-auth's account row."""

    id: str
    user_id: str
    provider: str
    subject: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class OAuthState:
    """One pending OAuth authorization, stored as a digest."""

    id: str
    provider: str
    state_digest: str
    created_at: datetime
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class SignInCode:
    """One pending passwordless code; only its Argon2id hash is stored."""

    id: str
    user_id: str
    email: str
    code_hash: str
    attempts: int
    created_at: datetime
    expires_at: datetime
