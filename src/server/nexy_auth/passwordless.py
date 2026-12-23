"""Sign in with a code mailed to an address, without a password.

Source: better-auth's email-otp plugin, read on 2026-12-23. Its code
expires after five minutes and allows three attempts, and its error
codes are INVALID_OTP, OTP_EXPIRED and TOO_MANY_ATTEMPTS. Here the code
is stored only as an Argon2id hash, never in clear, and every request
issues a new code that replaces the previous one.
"""

from __future__ import annotations

import secrets
from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

from nexy_auth.email_password import checked_email, normalize_email
from nexy_auth.errors import (
    InvalidCodeError,
    InvalidTokenError,
    OtpExpiredError,
    RateLimitedError,
    TooManyAttemptsError,
)
from nexy_auth.models import SignInCode, User
from nexy_auth.ports import (
    Clock,
    Mailer,
    PasswordHasher,
    RateLimiter,
    SignInCodeStore,
    UserStore,
)
from nexy_auth.session import IssuedSession, SessionService

CODE_DIGITS = 6
CODE_LIFETIME = timedelta(minutes=5)
MAX_ATTEMPTS = 3


class PasswordlessSignIn:
    """Mail a single-use code and sign in with it."""

    def __init__(
        self,
        users: UserStore,
        codes: SignInCodeStore,
        sessions: SessionService,
        mailer: Mailer,
        hasher: PasswordHasher,
        clock: Clock,
        limiter: RateLimiter,
        lifetime: timedelta = CODE_LIFETIME,
    ) -> None:
        self._users = users
        self._codes = codes
        self._sessions = sessions
        self._mailer = mailer
        self._hasher = hasher
        self._clock = clock
        self._limiter = limiter
        self._lifetime = lifetime

    def request_code(self, email: str) -> None:
        """Mail a fresh code, creating the user when the address is new."""
        normalized = checked_email(email)
        if not self._limiter.allow(f"sign-in-code:{normalized}"):
            raise RateLimitedError
        user = self._users.find_by_email(normalized) or self._create_user(normalized)
        self._issue_code(user.id, normalized)

    def _issue_code(self, user_id: str, email: str) -> None:
        """Replace any pending code for the address with a fresh one."""
        code = f"{secrets.randbelow(10**CODE_DIGITS):0{CODE_DIGITS}d}"
        now = self._clock.now()
        self._codes.remove_for_email(email)
        self._codes.add(
            SignInCode(
                id=uuid4().hex,
                user_id=user_id,
                email=email,
                code_hash=self._hasher.hash(code),
                attempts=0,
                created_at=now,
                expires_at=now + self._lifetime,
            )
        )
        self._mailer.send_sign_in_code(to=email, code=code)

    def verify_code(self, email: str, code: str) -> IssuedSession:
        """Check the code, mark the email verified and open a session."""
        record = self._codes.find_by_email(normalize_email(email))
        if record is None:
            raise InvalidCodeError
        if self._clock.now() >= record.expires_at:
            self._codes.remove(record.id)
            raise OtpExpiredError
        if not self._hasher.verify(code, record.code_hash):
            self._count_failure(record)
        self._codes.remove(record.id)
        user = self._users.find_by_id(record.user_id)
        if user is None:
            raise InvalidTokenError
        if not user.email_verified:
            verified = replace(user, email_verified=True, updated_at=self._clock.now())
            self._users.update(verified)
        return self._sessions.start(user.id)

    def _count_failure(self, record: SignInCode) -> None:
        """Store the attempt, and end the code on the last one."""
        attempts = record.attempts + 1
        if attempts >= MAX_ATTEMPTS:
            self._codes.remove(record.id)
            raise TooManyAttemptsError
        self._codes.update(replace(record, attempts=attempts))
        raise InvalidCodeError

    def _create_user(self, email: str) -> User:
        now = self._clock.now()
        user = User(
            id=uuid4().hex,
            name=email,
            email=email,
            email_verified=False,
            image=None,
            created_at=now,
            updated_at=now,
        )
        self._users.add(user)
        return user
