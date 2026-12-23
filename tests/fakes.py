"""Test doubles shared by the unit tests.

They implement the ports of nexy_auth in memory, so a test sets up its own
data and leaves nothing behind.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from nexy_auth.models import (
    Credential,
    OAuthAccount,
    OAuthState,
    Session,
    User,
    VerificationPurpose,
    VerificationToken,
)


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

    def find_by_id(self, user_id: str) -> User | None:
        return self.users.get(user_id)

    def find_by_email(self, email: str) -> User | None:
        return next((row for row in self.users.values() if row.email == email), None)

    def add(self, user: User) -> None:
        self.users[user.id] = user

    def update(self, user: User) -> None:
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

    def find_for_user(self, user_id: str) -> list[Session]:
        return [row for row in self.sessions.values() if row.user_id == user_id]

    def update(self, session: Session) -> None:
        self.sessions[session.id] = session

    def remove(self, session_id: str) -> None:
        self.sessions.pop(session_id, None)

    def remove_for_user(self, user_id: str) -> None:
        for session_id in [key for key, row in self.sessions.items() if row.user_id == user_id]:
            del self.sessions[session_id]


class InMemoryVerificationTokenStore:
    """A one-time token store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.tokens: dict[str, VerificationToken] = {}

    def add(self, token: VerificationToken) -> None:
        self.tokens[token.id] = token

    def find_by_digest(self, token_digest: str) -> VerificationToken | None:
        return next((row for row in self.tokens.values() if row.token_digest == token_digest), None)

    def remove(self, token_id: str) -> None:
        self.tokens.pop(token_id, None)

    def remove_for_user(self, user_id: str, purpose: VerificationPurpose) -> None:
        for token_id in [
            key
            for key, row in self.tokens.items()
            if row.user_id == user_id and row.purpose is purpose
        ]:
            del self.tokens[token_id]


class RecordingMailer:
    """A mailer that records what it would have sent."""

    def __init__(self) -> None:
        self.verifications: list[tuple[str, str]] = []
        self.resets: list[tuple[str, str]] = []

    def send_verification(self, to: str, token: str) -> None:
        self.verifications.append((to, token))

    def send_password_reset(self, to: str, token: str) -> None:
        self.resets.append((to, token))


class InMemoryOAuthAccountStore:
    """An OAuth account store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.accounts: dict[str, OAuthAccount] = {}

    def find(self, provider: str, subject: str) -> OAuthAccount | None:
        return next(
            (
                row
                for row in self.accounts.values()
                if row.provider == provider and row.subject == subject
            ),
            None,
        )

    def add(self, account: OAuthAccount) -> None:
        self.accounts[account.id] = account


class InMemoryOAuthStateStore:
    """An OAuth state store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.states: dict[str, OAuthState] = {}

    def add(self, state: OAuthState) -> None:
        self.states[state.id] = state

    def find_by_digest(self, state_digest: str) -> OAuthState | None:
        return next((row for row in self.states.values() if row.state_digest == state_digest), None)

    def remove(self, state_id: str) -> None:
        self.states.pop(state_id, None)


def make_user(
    now: datetime,
    user_id: str = "user-1",
    email: str = "ada@example.com",
    email_verified: bool = False,
) -> User:
    """Build a user row for a test."""
    return User(
        id=user_id,
        name="Ada",
        email=email,
        email_verified=email_verified,
        image=None,
        created_at=now,
        updated_at=now,
    )
