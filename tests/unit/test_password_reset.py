"""A password reset mails one token, changes the password and revokes sessions."""

from datetime import UTC, datetime, timedelta

import pytest
from nexy_auth.email_password import EmailPasswordService
from nexy_auth.errors import (
    InvalidCredentialsError,
    InvalidSessionError,
    InvalidTokenError,
    TokenExpiredError,
    WeakPasswordError,
)
from nexy_auth.models import VerificationPurpose
from nexy_auth.password import Argon2idHasher
from nexy_auth.password_reset import PasswordResetService
from nexy_auth.rate_limit import FixedWindowRateLimiter
from nexy_auth.session import SessionService
from nexy_auth.tokens import OneTimeTokens

from fakes import (
    FakeClock,
    InMemoryCredentialStore,
    InMemorySessionStore,
    InMemoryUserStore,
    InMemoryVerificationTokenStore,
    RecordingMailer,
)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
OLD_PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "a new correct horse battery"
HASHER = Argon2idHasher(memory_cost_kib=8192, time_cost=1)


def make_service() -> tuple[
    PasswordResetService,
    EmailPasswordService,
    SessionService,
    InMemoryVerificationTokenStore,
    RecordingMailer,
    FakeClock,
]:
    clock = FakeClock(NOW)
    users = InMemoryUserStore()
    credentials = InMemoryCredentialStore()
    sessions = SessionService(InMemorySessionStore(), clock)
    limiter = FixedWindowRateLimiter(clock=clock, limit=100)
    sign_in = EmailPasswordService(
        users=users,
        credentials=credentials,
        sessions=sessions,
        hasher=HASHER,
        clock=clock,
        limiter=limiter,
    )
    sign_in.sign_up("Ada", "ada@example.com", OLD_PASSWORD)
    store = InMemoryVerificationTokenStore()
    mailer = RecordingMailer()
    service = PasswordResetService(
        users=users,
        credentials=credentials,
        sessions=sessions,
        tokens=OneTimeTokens(store=store, clock=clock, lifetime=timedelta(hours=1)),
        mailer=mailer,
        hasher=HASHER,
    )
    return service, sign_in, sessions, store, mailer, clock


def test_request_mails_a_token_to_a_known_address() -> None:
    service, _, _, store, mailer, _ = make_service()

    service.request("  ADA@example.com ")

    ((to, token),) = mailer.resets
    assert to == "ada@example.com"
    assert next(iter(store.tokens.values())).purpose is VerificationPurpose.PASSWORD_RESET
    assert next(iter(store.tokens.values())).token_digest != token


def test_request_is_silent_for_an_unknown_address() -> None:
    service, _, _, store, mailer, _ = make_service()

    service.request("nobody@example.com")

    assert mailer.resets == []
    assert store.tokens == {}


def test_request_replaces_an_older_token() -> None:
    service, _, _, store, mailer, _ = make_service()
    service.request("ada@example.com")
    first = mailer.resets[0][1]

    service.request("ada@example.com")

    assert len(store.tokens) == 1
    with pytest.raises(InvalidTokenError):
        service.reset(first, NEW_PASSWORD)


def test_reset_changes_the_password_and_revokes_sessions() -> None:
    service, sign_in, sessions, _, mailer, _ = make_service()
    session = sign_in.sign_in("ada@example.com", OLD_PASSWORD)
    service.request("ada@example.com")
    token = mailer.resets[0][1]

    service.reset(token, NEW_PASSWORD)

    with pytest.raises(InvalidSessionError):
        sessions.authenticate(session.token)
    with pytest.raises(InvalidCredentialsError):
        sign_in.sign_in("ada@example.com", OLD_PASSWORD)
    assert sign_in.sign_in("ada@example.com", NEW_PASSWORD).token


def test_reset_refuses_a_weak_password_without_spending_the_token() -> None:
    service, _, _, _, mailer, _ = make_service()
    service.request("ada@example.com")
    token = mailer.resets[0][1]

    with pytest.raises(WeakPasswordError):
        service.reset(token, "short")

    service.reset(token, NEW_PASSWORD)


def test_reset_refuses_an_expired_token() -> None:
    service, _, _, _, mailer, clock = make_service()
    service.request("ada@example.com")
    token = mailer.resets[0][1]
    clock.advance(timedelta(hours=1))

    with pytest.raises(TokenExpiredError):
        service.reset(token, NEW_PASSWORD)


def test_reset_refuses_a_token_of_another_purpose() -> None:
    service, _, _, store, _, _ = make_service()
    tokens = OneTimeTokens(store=store, clock=FakeClock(NOW))
    value = tokens.issue("user-1", VerificationPurpose.EMAIL_VERIFICATION)

    with pytest.raises(InvalidTokenError):
        service.reset(value, NEW_PASSWORD)


def test_reset_refuses_a_token_whose_user_is_gone() -> None:
    service, _, _, store, _, _ = make_service()
    tokens = OneTimeTokens(store=store, clock=FakeClock(NOW))
    value = tokens.issue("deleted-user", VerificationPurpose.PASSWORD_RESET)

    with pytest.raises(InvalidTokenError):
        service.reset(value, NEW_PASSWORD)
