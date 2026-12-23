"""Sign-up, sign-in and sign-out with an email and a password."""

from __future__ import annotations

import secrets
from dataclasses import replace
from uuid import uuid4

from nexy_auth.errors import (
    EmailAlreadyRegisteredError,
    InvalidCredentialsError,
    InvalidEmailError,
    LongPasswordError,
    RateLimitedError,
    WeakPasswordError,
)
from nexy_auth.models import Credential, User
from nexy_auth.ports import Clock, CredentialStore, PasswordHasher, RateLimiter, UserStore
from nexy_auth.session import IssuedSession, SessionService

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128
MAX_EMAIL_LENGTH = 254


def normalize_email(email: str) -> str:
    """Trim and lowercase an email so lookups are case-insensitive."""
    return email.strip().lower()


def checked_email(email: str) -> str:
    """Return the normalized email, or refuse it."""
    normalized = normalize_email(email)
    local, separator, domain = normalized.partition("@")
    if (
        not separator
        or not local
        or not domain
        or "@" in domain
        or any(character.isspace() for character in normalized)
        or len(normalized) > MAX_EMAIL_LENGTH
    ):
        raise InvalidEmailError
    return normalized


def checked_password(password: str) -> None:
    """Refuse a password outside the accepted length."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise WeakPasswordError
    if len(password) > MAX_PASSWORD_LENGTH:
        raise LongPasswordError


class EmailPasswordService:
    """Create users and open sessions from an email and a password."""

    def __init__(
        self,
        users: UserStore,
        credentials: CredentialStore,
        sessions: SessionService,
        hasher: PasswordHasher,
        clock: Clock,
        limiter: RateLimiter,
    ) -> None:
        self._users = users
        self._credentials = credentials
        self._sessions = sessions
        self._hasher = hasher
        self._clock = clock
        self._limiter = limiter
        self._dummy_hash = hasher.hash(secrets.token_urlsafe(16))

    def sign_up(self, name: str, email: str, password: str) -> IssuedSession:
        """Create a user and open a session, refusing a taken email."""
        normalized = checked_email(email)
        checked_password(password)
        if self._users.find_by_email(normalized) is not None:
            raise EmailAlreadyRegisteredError
        user = self._new_user(name, normalized)
        self._users.add(user)
        password_hash = self._hasher.hash(password)
        self._credentials.add(
            Credential(id=uuid4().hex, user_id=user.id, password_hash=password_hash)
        )
        return self._sessions.start(user.id)

    def sign_in(self, email: str, password: str, client_key: str | None = None) -> IssuedSession:
        """Check the password and open a session, with one generic refusal.

        The attempt is counted before any hashing. The rate limit key is the
        client address when the transport knows it, and the email otherwise.
        """
        normalized = normalize_email(email)
        if not self._limiter.allow(f"sign-in:{client_key or normalized}"):
            raise RateLimitedError
        user = self._users.find_by_email(normalized)
        if user is None:
            self._hasher.verify(password, self._dummy_hash)
            raise InvalidCredentialsError
        credential = self._check_credential(user, password)
        if self._hasher.needs_rehash(credential.password_hash):
            self._credentials.update(replace(credential, password_hash=self._hasher.hash(password)))
        return self._sessions.start(user.id)

    def _check_credential(self, user: User, password: str) -> Credential:
        credential = self._credentials.find_by_user_id(user.id)
        if credential is None:
            self._hasher.verify(password, self._dummy_hash)
            raise InvalidCredentialsError
        if not self._hasher.verify(password, credential.password_hash):
            raise InvalidCredentialsError
        return credential

    def sign_out(self, token_value: str) -> None:
        """Revoke the session that carries the token."""
        self._sessions.revoke(token_value)

    def change_password(self, user_id: str, current_password: str, new_password: str) -> None:
        """Replace the password after checking the current one."""
        checked_password(new_password)
        credential = self._credentials.find_by_user_id(user_id)
        if credential is None:
            raise InvalidCredentialsError
        if not self._hasher.verify(current_password, credential.password_hash):
            raise InvalidCredentialsError
        self._credentials.update(replace(credential, password_hash=self._hasher.hash(new_password)))

    def _new_user(self, name: str, email: str) -> User:
        now = self._clock.now()
        return User(
            id=uuid4().hex,
            name=name,
            email=email,
            email_verified=False,
            image=None,
            created_at=now,
            updated_at=now,
        )
