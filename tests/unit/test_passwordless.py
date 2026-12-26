"""A mailed code signs its owner in once, and only before it expires."""

from datetime import UTC, datetime, timedelta

import pytest
from nexy_auth.errors import (
    InvalidCodeError,
    InvalidEmailError,
    InvalidTokenError,
    OtpExpiredError,
    RateLimitedError,
    TooManyAttemptsError,
)
from nexy_auth.models import User
from nexy_auth.password import Argon2idHasher
from nexy_auth.passwordless import PasswordlessSignIn
from nexy_auth.rate_limit import FixedWindowRateLimiter
from nexy_auth.session import SessionService

from fakes import (
    FakeClock,
    InMemorySessionStore,
    InMemorySignInCodeStore,
    InMemoryUserStore,
    RecordingMailer,
)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
HASHER = Argon2idHasher(memory_cost_kib=8192, time_cost=1)


def make_service(
    limit: int = 100,
) -> tuple[
    PasswordlessSignIn,
    InMemoryUserStore,
    InMemorySignInCodeStore,
    RecordingMailer,
    FakeClock,
    SessionService,
]:
    clock = FakeClock(NOW)
    users = InMemoryUserStore()
    codes = InMemorySignInCodeStore()
    sessions = SessionService(store=InMemorySessionStore(), clock=clock)
    mailer = RecordingMailer()
    service = PasswordlessSignIn(
        users=users,
        codes=codes,
        sessions=sessions,
        mailer=mailer,
        hasher=HASHER,
        clock=clock,
        limiter=FixedWindowRateLimiter(clock=clock, limit=limit),
    )
    return service, users, codes, mailer, clock, sessions


def test_request_code_mails_a_six_digit_code_and_stores_only_its_hash() -> None:
    service, users, codes, mailer, _, _ = make_service()

    service.request_code("  ADA@Example.com ")

    ((to, code),) = mailer.codes
    assert to == "ada@example.com"
    assert len(code) == 6 and code.isdigit()
    stored = codes.find_by_email("ada@example.com")
    assert stored is not None
    assert stored.code_hash != code
    assert stored.code_hash.startswith("$argon2id$")
    user = users.find_by_email("ada@example.com")
    assert user is not None and user.email_verified is False


def test_request_code_reuses_an_existing_user() -> None:
    service, users, _, mailer, _, _ = make_service()
    service.request_code("ada@example.com")
    existing = users.find_by_email("ada@example.com")

    service.request_code("ada@example.com")

    assert users.find_by_email("ada@example.com") == existing
    assert len(mailer.codes) == 2


def test_request_code_replaces_the_previous_code() -> None:
    service, _, codes, mailer, _, _ = make_service()
    service.request_code("ada@example.com")
    first = mailer.codes[0][1]
    service.request_code("ada@example.com")

    assert len(codes.codes) == 1
    with pytest.raises(InvalidCodeError):
        service.verify_code("ada@example.com", first)


def test_request_code_refuses_an_invalid_email() -> None:
    service, _, codes, mailer, _, _ = make_service()

    with pytest.raises(InvalidEmailError):
        service.request_code("not-an-email")

    assert mailer.codes == []
    assert codes.codes == {}


def test_request_code_is_rate_limited_per_email() -> None:
    service, _, _, mailer, _, _ = make_service(limit=1)
    service.request_code("ada@example.com")

    with pytest.raises(RateLimitedError):
        service.request_code("ada@example.com")

    assert len(mailer.codes) == 1


def test_verify_code_signs_in_and_marks_the_email_verified() -> None:
    service, users, codes, mailer, _, sessions = make_service()
    service.request_code("ada@example.com")
    code = mailer.codes[0][1]

    issued = service.verify_code("ada@example.com", code)

    assert sessions.authenticate(issued.token).user_id == issued.session.user_id
    assert users.find_by_email("ada@example.com").email_verified is True
    assert codes.codes == {}
    with pytest.raises(InvalidCodeError):
        service.verify_code("ada@example.com", code)


def test_verify_code_keeps_an_already_verified_user_verified() -> None:
    service, users, _, mailer, _, _ = make_service()
    users.add(
        User(
            id="user-9",
            name="Ada",
            email="ada@example.com",
            email_verified=True,
            image=None,
            created_at=NOW,
            updated_at=NOW,
        )
    )
    service.request_code("ada@example.com")

    issued = service.verify_code("ada@example.com", mailer.codes[0][1])

    assert issued.session.user_id == "user-9"


def test_verify_code_refuses_an_unknown_email() -> None:
    service, _, _, _, _, _ = make_service()

    with pytest.raises(InvalidCodeError):
        service.verify_code("nobody@example.com", "123456")


def test_verify_code_counts_wrong_attempts_and_then_refuses() -> None:
    service, _, codes, mailer, _, _ = make_service()
    service.request_code("ada@example.com")
    wrong = "000000" if mailer.codes[0][1] != "000000" else "111111"

    with pytest.raises(InvalidCodeError):
        service.verify_code("ada@example.com", wrong)
    assert codes.find_by_email("ada@example.com").attempts == 1
    with pytest.raises(InvalidCodeError):
        service.verify_code("ada@example.com", wrong)
    with pytest.raises(TooManyAttemptsError):
        service.verify_code("ada@example.com", wrong)

    assert codes.codes == {}
    with pytest.raises(InvalidCodeError):
        service.verify_code("ada@example.com", mailer.codes[0][1])


def test_verify_code_refuses_an_expired_code_and_removes_it() -> None:
    service, _, codes, mailer, clock, _ = make_service()
    service.request_code("ada@example.com")
    clock.advance(timedelta(minutes=5))

    with pytest.raises(OtpExpiredError):
        service.verify_code("ada@example.com", mailer.codes[0][1])

    assert codes.codes == {}


def test_verify_code_refuses_when_the_user_is_gone() -> None:
    service, users, _, mailer, _, _ = make_service()
    service.request_code("ada@example.com")
    users.users.clear()

    with pytest.raises(InvalidTokenError):
        service.verify_code("ada@example.com", mailer.codes[0][1])
