"""Confirming an email address with a single-use link token."""

from __future__ import annotations

from dataclasses import replace

from nexy_auth.errors import (
    EmailAlreadyVerifiedError,
    InvalidTokenError,
    UserNotFoundError,
)
from nexy_auth.models import User, VerificationPurpose
from nexy_auth.ports import Clock, Mailer, UserStore
from nexy_auth.tokens import OneTimeTokens


class EmailVerificationService:
    """Send and consume email verification tokens."""

    def __init__(
        self,
        users: UserStore,
        tokens: OneTimeTokens,
        mailer: Mailer,
        clock: Clock,
    ) -> None:
        self._users = users
        self._tokens = tokens
        self._mailer = mailer
        self._clock = clock

    def send(self, user_id: str) -> None:
        """Mail a fresh verification token, replacing an older one."""
        user = self._users.find_by_id(user_id)
        if user is None:
            raise UserNotFoundError
        if user.email_verified:
            raise EmailAlreadyVerifiedError
        token = self._tokens.issue(user.id, VerificationPurpose.EMAIL_VERIFICATION)
        self._mailer.send_verification(to=user.email, token=token)

    def verify(self, token_value: str) -> User:
        """Spend the token and mark its user's email as verified."""
        record = self._tokens.consume(token_value, VerificationPurpose.EMAIL_VERIFICATION)
        user = self._users.find_by_id(record.user_id)
        if user is None:
            raise InvalidTokenError
        verified = replace(user, email_verified=True, updated_at=self._clock.now())
        self._users.update(verified)
        return verified
