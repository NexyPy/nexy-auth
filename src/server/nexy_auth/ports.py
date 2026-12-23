"""The interfaces the domain needs from its host application.

Each port is a Protocol: the domain depends on the shape, and the host
application passes its own database, clock or mail sender at construction.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Protocol

from nexy_auth.models import (
    Credential,
    OAuthAccount,
    OAuthState,
    Session,
    SignInCode,
    User,
    VerificationPurpose,
    VerificationToken,
)


class Clock(Protocol):
    """The current time, injected so a test never sleeps."""

    def now(self) -> datetime: ...


class RateLimiter(Protocol):
    """A counter that refuses an attempt over its limit."""

    def allow(self, key: str) -> bool: ...


class Mailer(Protocol):
    """Delivers the links a person needs, through the host's mail stack."""

    def send_verification(self, to: str, token: str) -> None: ...

    def send_password_reset(self, to: str, token: str) -> None: ...

    def send_sign_in_code(self, to: str, code: str) -> None: ...


class PasswordHasher(Protocol):
    """A one-way password hash that can be checked and upgraded."""

    def hash(self, password: str) -> str: ...

    def verify(self, password: str, encoded_hash: str) -> bool: ...

    def needs_rehash(self, encoded_hash: str) -> bool: ...


class UserStore(Protocol):
    """Persistence for user rows."""

    def find_by_id(self, user_id: str) -> User | None: ...

    def find_by_email(self, email: str) -> User | None: ...

    def add(self, user: User) -> None: ...

    def update(self, user: User) -> None: ...


class CredentialStore(Protocol):
    """Persistence for password credentials."""

    def find_by_user_id(self, user_id: str) -> Credential | None: ...

    def add(self, credential: Credential) -> None: ...

    def update(self, credential: Credential) -> None: ...


class VerificationTokenStore(Protocol):
    """Persistence for single-use tokens."""

    def add(self, token: VerificationToken) -> None: ...

    def find_by_digest(self, token_digest: str) -> VerificationToken | None: ...

    def remove(self, token_id: str) -> None: ...

    def remove_for_user(self, user_id: str, purpose: VerificationPurpose) -> None: ...


class SignInCodeStore(Protocol):
    """Persistence for passwordless codes, one row per address."""

    def add(self, code: SignInCode) -> None: ...

    def find_by_email(self, email: str) -> SignInCode | None: ...

    def update(self, code: SignInCode) -> None: ...

    def remove(self, code_id: str) -> None: ...

    def remove_for_email(self, email: str) -> None: ...


class OAuthAccountStore(Protocol):
    """Persistence for the identities a provider has confirmed."""

    def find(self, provider: str, subject: str) -> OAuthAccount | None: ...

    def add(self, account: OAuthAccount) -> None: ...


class OAuthStateStore(Protocol):
    """Persistence for pending OAuth authorizations."""

    def add(self, state: OAuthState) -> None: ...

    def find_by_digest(self, state_digest: str) -> OAuthState | None: ...

    def remove(self, state_id: str) -> None: ...


class HttpTransport(Protocol):
    """The HTTP calls a provider adapter makes, injected by the host application.

    post_form sends form fields and returns the decoded JSON object.
    get_json sends a GET and returns the decoded JSON value, which is an
    object for a profile and a list for the GitHub emails.
    """

    def post_form(
        self, url: str, fields: Mapping[str, str], headers: Mapping[str, str]
    ) -> Mapping[str, object]: ...

    def get_json(self, url: str, headers: Mapping[str, str]) -> object: ...


class SessionStore(Protocol):
    """Persistence for session rows."""

    def add(self, session: Session) -> None: ...

    def find_by_digest(self, token_digest: str) -> Session | None: ...

    def find_for_user(self, user_id: str) -> list[Session]: ...

    def update(self, session: Session) -> None: ...

    def remove(self, session_id: str) -> None: ...

    def remove_for_user(self, user_id: str) -> None: ...
