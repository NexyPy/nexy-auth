"""The state parameter that ties an OAuth callback to its authorization.

Source: RFC 6749 section 10.12 and RFC 9700, the OAuth 2.0 Security Best
Current Practice, read on 2026-12-22. The state is a CSRF token for the
redirect: it is stored as a digest, bound to one provider, valid for ten
minutes and spent on first use.
"""

from __future__ import annotations

import secrets
from datetime import timedelta
from uuid import uuid4

from nexy_auth.errors import InvalidTokenError, TokenExpiredError
from nexy_auth.models import OAuthState, digest_token
from nexy_auth.ports import Clock, OAuthStateStore

STATE_BYTES = 32
DEFAULT_LIFETIME = timedelta(minutes=10)


class OAuthStates:
    """Issue and consume the state of an OAuth authorization."""

    def __init__(
        self,
        store: OAuthStateStore,
        clock: Clock,
        lifetime: timedelta = DEFAULT_LIFETIME,
    ) -> None:
        self._store = store
        self._clock = clock
        self._lifetime = lifetime

    @property
    def lifetime_seconds(self) -> int:
        """The state lifetime in seconds, for the verifier cookie's Max-Age."""
        return int(self._lifetime.total_seconds())

    def issue(self, provider: str) -> str:
        """Store a fresh state for the provider and return its value."""
        now = self._clock.now()
        value = secrets.token_urlsafe(STATE_BYTES)
        self._store.add(
            OAuthState(
                id=uuid4().hex,
                provider=provider,
                state_digest=digest_token(value),
                created_at=now,
                expires_at=now + self._lifetime,
            )
        )
        return value

    def consume(self, value: str, provider: str) -> OAuthState:
        """Spend the state once and return it, or refuse it."""
        record = self._store.find_by_digest(digest_token(value))
        if record is None or record.provider != provider:
            raise InvalidTokenError
        self._store.remove(record.id)
        if self._clock.now() >= record.expires_at:
            raise TokenExpiredError
        return record
