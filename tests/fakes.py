"""Test doubles shared by the unit tests.

They implement the ports of nexy_auth in memory, so a test sets up its own
data and leaves nothing behind.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from nexy_auth.models import Credential, Session, User


class FakeClock:
    """A clock the test moves by hand."""

    def __init__(self, now: datetime) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


class InMemoryUserStore:
    """A user store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.users: dict[str, User] = {}

    def find_by_email(self, email: str) -> User | None:
        return next((row for row in self.users.values() if row.email == email), None)

    def add(self, user: User) -> None:
        self.users[user.id] = user


class InMemoryCredentialStore:
    """A credential store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.credentials: dict[str, Credential] = {}

    def find_by_user_id(self, user_id: str) -> Credential | None:
        return next((row for row in self.credentials.values() if row.user_id == user_id), None)

    def add(self, credential: Credential) -> None:
        self.credentials[credential.id] = credential

    def update(self, credential: Credential) -> None:
        self.credentials[credential.id] = credential


class InMemorySessionStore:
    """A session store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.sessions: dict[str, Session] = {}

    def add(self, session: Session) -> None:
        self.sessions[session.id] = session

    def find_by_digest(self, token_digest: str) -> Session | None:
        return next(
            (row for row in self.sessions.values() if row.token_digest == token_digest), None
        )

    def update(self, session: Session) -> None:
        self.sessions[session.id] = session

    def remove(self, session_id: str) -> None:
        self.sessions.pop(session_id, None)
