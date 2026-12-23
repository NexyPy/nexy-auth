"""Issuing, checking, rotating and revoking database sessions."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from uuid import uuid4

from nexy_auth.errors import InvalidSessionError, SessionExpiredError
from nexy_auth.models import Session, SessionToken
from nexy_auth.ports import Clock, SessionStore

COOKIE_NAME = "nexy_auth.session_token"
DEFAULT_LIFETIME = timedelta(days=7)
DEFAULT_UPDATE_AGE = timedelta(days=1)


@dataclass(frozen=True, slots=True)
class SessionCookie:
    """The Set-Cookie header that carries a session token."""

    token: str
    max_age_seconds: int
    secure: bool = True

    def set_header(self) -> str:
        return self._render(self.max_age_seconds)

    def clear_header(self) -> str:
        return self._render(0)

    def _render(self, max_age_seconds: int) -> str:
        attributes = [
            f"{COOKIE_NAME}={self.token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            f"Max-Age={max_age_seconds}",
        ]
        if self.secure:
            attributes.append("Secure")
        return "; ".join(attributes)


@dataclass(frozen=True, slots=True)
class IssuedSession:
    """A session row and the cookie that carries its token."""

    session: Session
    cookie: SessionCookie

    @property
    def token(self) -> str:
        return self.cookie.token


class SessionService:
    """Manage database sessions through a store and a clock."""

    def __init__(
        self,
        store: SessionStore,
        clock: Clock,
        lifetime: timedelta = DEFAULT_LIFETIME,
        update_age: timedelta = DEFAULT_UPDATE_AGE,
        secure_cookie: bool = True,
    ) -> None:
        self._store = store
        self._clock = clock
        self._lifetime = lifetime
        self._update_age = update_age
        self._secure_cookie = secure_cookie

    def start(
        self,
        user_id: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> IssuedSession:
        """Create a session for the user and return it with its cookie."""
        now = self._clock.now()
        token = SessionToken.generate()
        session = _build_session(user_id, token, now, self._lifetime, ip_address, user_agent)
        self._store.add(session)
        return IssuedSession(
            session=session,
            cookie=_issue_cookie(self._lifetime, self._secure_cookie, token.value),
        )

    def authenticate(self, token_value: str) -> Session:
        """Return the live session of a token, or refuse it."""
        token = SessionToken.from_value(token_value)
        session = self._store.find_by_digest(token.digest)
        if session is None:
            raise InvalidSessionError
        now = self._clock.now()
        if now >= session.expires_at:
            self._store.remove(session.id)
            raise SessionExpiredError
        if now - session.last_used_at < self._update_age:
            return session
        renewed = replace(session, last_used_at=now, expires_at=now + self._lifetime)
        self._store.update(renewed)
        return renewed

    def rotate(self, token_value: str) -> IssuedSession:
        """Replace the token of a live session; the old token stops working."""
        session = self.authenticate(token_value)
        token = SessionToken.generate()
        rotated = replace(session, token_digest=token.digest)
        self._store.update(rotated)
        return IssuedSession(
            session=rotated,
            cookie=_issue_cookie(self._lifetime, self._secure_cookie, token.value),
        )

    def revoke(self, token_value: str) -> None:
        """Remove the session of a token, if it exists."""
        token = SessionToken.from_value(token_value)
        session = self._store.find_by_digest(token.digest)
        if session is not None:
            self._store.remove(session.id)

    def revoke_all(self, user_id: str) -> None:
        """Remove every session of a user."""
        self._store.remove_for_user(user_id)

    def list_active(self, user_id: str) -> list[Session]:
        """Return the user's live sessions, most recently used first."""
        now = self._clock.now()
        sessions = [row for row in self._store.find_for_user(user_id) if now < row.expires_at]
        return sorted(sessions, key=lambda row: row.last_used_at, reverse=True)

    def revoke_by_id(self, user_id: str, session_id: str) -> None:
        """Remove one session of the user, never another user's."""
        for row in self._store.find_for_user(user_id):
            if row.id == session_id:
                self._store.remove(row.id)
                return
        raise InvalidSessionError

    def revoke_others(self, user_id: str, keep: str) -> None:
        """Remove every session of the user except one."""
        for row in self._store.find_for_user(user_id):
            if row.id != keep:
                self._store.remove(row.id)


def _build_session(
    user_id: str,
    token: SessionToken,
    now: datetime,
    lifetime: timedelta,
    ip_address: str | None,
    user_agent: str | None,
) -> Session:
    """Build one session row; the store keeps only the token digest."""
    return Session(
        id=uuid4().hex,
        user_id=user_id,
        token_digest=token.digest,
        created_at=now,
        expires_at=now + lifetime,
        last_used_at=now,
        ip_address=ip_address,
        user_agent=user_agent,
    )


def _issue_cookie(lifetime: timedelta, secure: bool, token: str) -> SessionCookie:
    """Build the cookie that carries a fresh session token."""
    seconds = int(lifetime.total_seconds())
    return SessionCookie(token=token, max_age_seconds=seconds, secure=secure)
