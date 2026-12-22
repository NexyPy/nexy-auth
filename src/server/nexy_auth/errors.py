"""Errors with the same machine names as better-auth's base error codes.

Source: better-auth/better-auth, packages/core/src/error/codes.ts, read on
2026-12-22. A client that already handles a better-auth code keeps working.
"""

from __future__ import annotations


class AuthError(Exception):
    """Base refusal; ``code`` is the stable name a client switches on."""

    code = "AUTH_ERROR"

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or self.code)


class InvalidCredentialsError(AuthError):
    code = "INVALID_EMAIL_OR_PASSWORD"


class EmailAlreadyRegisteredError(AuthError):
    code = "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL"


class WeakPasswordError(AuthError):
    code = "PASSWORD_TOO_SHORT"


class LongPasswordError(AuthError):
    code = "PASSWORD_TOO_LONG"


class InvalidEmailError(AuthError):
    code = "INVALID_EMAIL"


class EmailNotVerifiedError(AuthError):
    code = "EMAIL_NOT_VERIFIED"


class InvalidSessionError(AuthError):
    code = "INVALID_TOKEN"


class InvalidTokenError(AuthError):
    code = "INVALID_TOKEN"


class TokenExpiredError(AuthError):
    code = "TOKEN_EXPIRED"


class SessionExpiredError(AuthError):
    code = "SESSION_EXPIRED"


class UserNotFoundError(AuthError):
    code = "USER_NOT_FOUND"


class EmailAlreadyVerifiedError(AuthError):
    code = "EMAIL_ALREADY_VERIFIED"


class RateLimitedError(AuthError):
    code = "TOO_MANY_REQUESTS"
