"""Errors with the same machine names as better-auth's base error codes.

Source: better-auth/better-auth, packages/core/src/error/codes.ts, read on
2026-12-22. A client that already handles a better-auth code keeps working.
``status`` is the HTTP answer the transport sends, matching better-auth's
route statuses where they exist (401 for bad credentials, 422 for a taken
email, 403 for a bad origin, 400 for a password outside its bounds).
"""

from __future__ import annotations


class AuthError(Exception):
    """Base refusal; ``code`` is the stable name and ``status`` the HTTP answer."""

    code = "AUTH_ERROR"
    status = 400

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or self.code)


class InvalidCredentialsError(AuthError):
    code = "INVALID_EMAIL_OR_PASSWORD"
    status = 401


class EmailAlreadyRegisteredError(AuthError):
    code = "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL"
    status = 422


class WeakPasswordError(AuthError):
    code = "PASSWORD_TOO_SHORT"


class LongPasswordError(AuthError):
    code = "PASSWORD_TOO_LONG"


class InvalidEmailError(AuthError):
    code = "INVALID_EMAIL"


class EmailNotVerifiedError(AuthError):
    code = "EMAIL_NOT_VERIFIED"
    status = 403


class InvalidSessionError(AuthError):
    code = "INVALID_TOKEN"
    status = 401


class InvalidTokenError(AuthError):
    code = "INVALID_TOKEN"


class TokenExpiredError(AuthError):
    code = "TOKEN_EXPIRED"


class SessionExpiredError(AuthError):
    code = "SESSION_EXPIRED"
    status = 401


class UserNotFoundError(AuthError):
    code = "USER_NOT_FOUND"


class EmailAlreadyVerifiedError(AuthError):
    code = "EMAIL_ALREADY_VERIFIED"


class RateLimitedError(AuthError):
    code = "TOO_MANY_REQUESTS"
    status = 429


class RequestBodyTooLargeError(AuthError):
    code = "BODY_TOO_LARGE"
    status = 413


class MalformedBodyError(AuthError):
    code = "INVALID_BODY"


class MissingOriginError(AuthError):
    code = "MISSING_OR_NULL_ORIGIN"
    status = 403


class InvalidOriginError(AuthError):
    code = "INVALID_ORIGIN"
    status = 403


class MissingFieldError(AuthError):
    code = "MISSING_FIELD"


class NotFoundError(AuthError):
    code = "NOT_FOUND"
    status = 404


class ProviderNotFoundError(AuthError):
    code = "PROVIDER_NOT_FOUND"
    status = 404


class ProviderExchangeError(AuthError):
    code = "FAILED_TO_GET_USER_INFO"
    status = 502


class InvalidCodeError(AuthError):
    code = "INVALID_OTP"


class OtpExpiredError(AuthError):
    code = "OTP_EXPIRED"


class TooManyAttemptsError(AuthError):
    code = "TOO_MANY_ATTEMPTS"
    status = 429
