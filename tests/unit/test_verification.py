"""Email verification mails one token, spends it once and flips the flag."""

from datetime import UTC, datetime, timedelta

import pytest
from nexy_auth.errors import (
    EmailAlreadyVerifiedError,
    InvalidTokenError,
    UserNotFoundError,
)
from nexy_auth.models import VerificationPurpose
from nexy_auth.tokens import OneTimeTokens
from nexy_auth.verification import EmailVerificationService

from fakes import (
    FakeClock,
    InMemoryUserStore,
    InMemoryVerificationTokenStore,
    RecordingMailer,
    make_user,
)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def make_service() -> tuple[
    EmailVerificationService,
    InMemoryUserStore,
    InMemoryVerificationTokenStore,
    RecordingMailer,
]:
    users = InMemoryUserStore()
    store = InMemoryVerificationTokenStore()
    mailer = RecordingMailer()
    clock = FakeClock(NOW)
    service = EmailVerificationService(
        users=users,
        tokens=OneTimeTokens(store=store, clock=clock, lifetime=timedelta(hours=1)),
        mailer=mailer,
        clock=clock,
    )
    users.add(make_user(NOW))
    return service, users, store, mailer


def test_send_mails_a_token_and_stores_only_its_digest() -> None:
    service, _, store, mailer = make_service()

    service.send("user-1")

    ((to, token),) = mailer.verifications
    assert to == "ada@example.com"
    assert next(iter(store.tokens.values())).token_digest != token


def test_send_refuses_an_unknown_user() -> None:
    service, _, _, mailer = make_service()

    with pytest.raises(UserNotFoundError):
        service.send("nobody")

    assert mailer.verifications == []


def test_send_refuses_an_already_verified_user() -> None:
    service, users, _, mailer = make_service()
    users.users["user-1"] = make_user(NOW, email_verified=True)

    with pytest.raises(EmailAlreadyVerifiedError):
        service.send("user-1")

    assert mailer.verifications == []


def test_verify_marks_the_email_verified_and_spends_the_token() -> None:
    service, users, store, mailer = make_service()
    service.send("user-1")
    token = mailer.verifications[0][1]

    verified = service.verify(token)

    assert verified.email_verified is True
    assert users.find_by_id("user-1").email_verified is True
    assert store.tokens == {}
    with pytest.raises(InvalidTokenError):
        service.verify(token)


def test_verify_refuses_a_token_of_another_purpose() -> None:
    service, _, store, _ = make_service()
    tokens = OneTimeTokens(store=store, clock=FakeClock(NOW))
    value = tokens.issue("user-1", VerificationPurpose.PASSWORD_RESET)

    with pytest.raises(InvalidTokenError):
        service.verify(value)


def test_verify_refuses_a_token_whose_user_is_gone() -> None:
    service, _, store, _ = make_service()
    tokens = OneTimeTokens(store=store, clock=FakeClock(NOW))
    value = tokens.issue("deleted-user", VerificationPurpose.EMAIL_VERIFICATION)

    with pytest.raises(InvalidTokenError):
        service.verify(value)
