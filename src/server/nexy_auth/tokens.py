"""Single-use tokens for email verification and password reset."""

from __future__ import annotations

import secrets
from datetime import timedelta
from uuid import uuid4

from nexy_auth.errors import InvalidTokenError, TokenExpiredError
from nexy_auth.models import VerificationPurpose, VerificationToken, digest_token
from nexy_auth.ports import Clock, VerificationTokenStore

TOKEN_BYTES = 32
DEFAULT_LIFETIME = timedelta(hours=1)


class OneTimeTokens:
    """Create and consume single-use tokens through a store and a clock."""

    def __init__(
        self,
        store: VerificationTokenStore,
        clock: Clock,
        lifetime: timedelta = DEFAULT_LIFETIME,
    ) -> None:
        self._store = store
        self._clock = clock
        self._lifetime = lifetime

    def issue(self, user_id: str, purpose: VerificationPurpose) -> str:
        """Replace the user's older tokens of this purpose and return the new value."""
        self._store.remove_for_user(user_id, purpose)
        now = self._clock.now()
        value = secrets.token_urlsafe(TOKEN_BYTES)
        self._store.add(
            VerificationToken(
                id=uuid4().hex,
                user_id=user_id,
                purpose=purpose,
                token_digest=digest_token(value),
                created_at=now,
                expires_at=now + self._lifetime,
            )
        )
        return value

    def consume(self, value: str, purpose: VerificationPurpose) -> VerificationToken:
        """Spend the token once and return its row, or refuse it."""
        record = self._store.find_by_digest(digest_token(value))
        if record is None or record.purpose is not purpose:
            raise InvalidTokenError
        self._store.remove(record.id)
        if self._clock.now() >= record.expires_at:
            raise TokenExpiredError
        return record
