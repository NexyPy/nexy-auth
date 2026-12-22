"""The interfaces the domain needs from its host application.

Each port is a Protocol: the domain depends on the shape, and the host
application passes its own database, clock or mail sender at construction.
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from nexy_auth.models import Credential, Session, User


class Clock(Protocol):
    """The current time, injected so a test never sleeps."""

    def now(self) -> datetime: ...


class PasswordHasher(Protocol):
    """A one-way password hash that can be checked and upgraded."""

    def hash(self, password: str) -> str: ...

    def verify(self, password: str, encoded_hash: str) -> bool: ...

    def needs_rehash(self, encoded_hash: str) -> bool: ...


class UserStore(Protocol):
    """Persistence for user rows."""

    def find_by_email(self, email: str) -> User | None: ...

    def add(self, user: User) -> None: ...


class CredentialStore(Protocol):
    """Persistence for password credentials."""

    def find_by_user_id(self, user_id: str) -> Credential | None: ...

    def add(self, credential: Credential) -> None: ...

    def update(self, credential: Credential) -> None: ...


class SessionStore(Protocol):
    """Persistence for session rows."""

    def add(self, session: Session) -> None: ...

    def find_by_digest(self, token_digest: str) -> Session | None: ...

    def update(self, session: Session) -> None: ...

    def remove(self, session_id: str) -> None: ...
