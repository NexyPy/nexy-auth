"""Email and password sign-up and sign-in refuse hostile input and keep secrets hashed."""

from datetime import UTC, datetime, timedelta

import pytest
from nexy_auth.email_password import EmailPasswordService
from nexy_auth.errors import (
    EmailAlreadyRegisteredError,
    InvalidCredentialsError,
    InvalidEmailError,
    InvalidSessionError,
    LongPasswordError,
    RateLimitedError,
    WeakPasswordError,
)
from nexy_auth.models import User
from nexy_auth.password import Argon2idHasher
from nexy_auth.rate_limit import FixedWindowRateLimiter
from nexy_auth.session import SessionService

from fakes import (
    FakeClock,
    InMemoryCredentialStore,
    InMemorySessionStore,
    InMemoryUserStore,
    make_user,
)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
PASSWORD = "correct horse battery staple"
WEAK_HASHER = Argon2idHasher(memory_cost_kib=8192, time_cost=1)
STRONG_HASHER = Argon2idHasher()


def make_service(
    hasher: Argon2idHasher = WEAK_HASHER,
) -> tuple[EmailPasswordService, InMemoryUserStore, InMemoryCredentialStore]:
    return build_service(hasher)[:3]


def build_service(
    hasher: Argon2idHasher = WEAK_HASHER,
) -> tuple[
    EmailPasswordService,
    InMemoryUserStore,
    InMemoryCredentialStore,
    SessionService,
]:
    users = InMemoryUserStore()
    credentials = InMemoryCredentialStore()
    sessions = SessionService(InMemorySessionStore(), FakeClock(NOW))
    limiter = FixedWindowRateLimiter(clock=FakeClock(NOW), limit=3, window=timedelta(minutes=1))
    service = EmailPasswordService(
        users=users,
        credentials=credentials,
        sessions=sessions,
        hasher=hasher,
        clock=FakeClock(NOW),
        limiter=limiter,
    )
    return service, users, credentials, sessions


def test_sign_up_stores_a_normalized_email_and_a_working_session() -> None:
    service, users, _, sessions = build_service()

    issued = service.sign_up("Ada", "  Ada@Example.COM ", PASSWORD)

    assert [user.email for user in users.users.values()] == ["ada@example.com"]
    assert sessions.authenticate(issued.token).user_id == issued.session.user_id


def test_sign_up_never_stores_the_plaintext_password() -> None:
    service, _, credentials = make_service()

    service.sign_up("Ada", "ada@example.com", PASSWORD)

    stored = next(iter(credentials.credentials.values())).password_hash
    assert PASSWORD not in stored
    assert stored.startswith("$argon2id$")


@pytest.mark.parametrize("email", ["", "no-at-sign", "a@", "@b", "a@b@c", "a b@c", "a@b c"])
def test_sign_up_refuses_an_invalid_email(email: str) -> None:
    service, users, _ = make_service()

    with pytest.raises(InvalidEmailError):
        service.sign_up("Ada", email, PASSWORD)

    assert users.users == {}


def test_sign_up_refuses_a_short_password() -> None:
    service, users, _ = make_service()

    with pytest.raises(WeakPasswordError):
        service.sign_up("Ada", "ada@example.com", "seven77")

    assert users.users == {}


def test_sign_up_refuses_a_long_password() -> None:
    service, users, _ = make_service()

    with pytest.raises(LongPasswordError):
        service.sign_up("Ada", "ada@example.com", "x" * 129)

    assert users.users == {}


def test_sign_up_refuses_an_email_that_already_exists_in_another_case() -> None:
    service, _, _ = make_service()
    service.sign_up("Ada", "ada@example.com", PASSWORD)

    with pytest.raises(EmailAlreadyRegisteredError):
        service.sign_up("Ada again", "ADA@example.com", PASSWORD)


def test_sign_in_returns_a_session_for_the_right_password() -> None:
    service, _, _ = make_service()
    signed_up = service.sign_up("Ada", "ada@example.com", PASSWORD)

    signed_in = service.sign_in("ada@example.com", PASSWORD)

    assert signed_in.session.user_id == signed_up.session.user_id


def test_sign_in_refuses_an_unknown_email_with_the_generic_error() -> None:
    service, _, _ = make_service()

    with pytest.raises(InvalidCredentialsError) as refused:
        service.sign_in("nobody@example.com", PASSWORD)

    assert refused.value.code == "INVALID_EMAIL_OR_PASSWORD"


def test_sign_in_refuses_a_wrong_password_with_the_generic_error() -> None:
    service, _, _ = make_service()
    service.sign_up("Ada", "ada@example.com", PASSWORD)

    with pytest.raises(InvalidCredentialsError) as refused:
        service.sign_in("ada@example.com", "another password")

    assert refused.value.code == "INVALID_EMAIL_OR_PASSWORD"


def test_sign_in_refuses_a_user_without_a_credential() -> None:
    service, users, _ = make_service()
    users.add(
        User(
            id="user-1",
            name="Ada",
            email="ada@example.com",
            email_verified=False,
            image=None,
            created_at=NOW,
            updated_at=NOW,
        )
    )

    with pytest.raises(InvalidCredentialsError):
        service.sign_in("ada@example.com", PASSWORD)


def test_sign_in_upgrades_an_old_hash_after_a_successful_check() -> None:
    old_service, users, credentials = make_service()
    old_service.sign_up("Ada", "ada@example.com", PASSWORD)
    strong_service = EmailPasswordService(
        users=users,
        credentials=credentials,
        sessions=SessionService(InMemorySessionStore(), FakeClock(NOW)),
        hasher=STRONG_HASHER,
        clock=FakeClock(NOW),
        limiter=FixedWindowRateLimiter(clock=FakeClock(NOW), limit=3),
    )

    strong_service.sign_in("ada@example.com", PASSWORD)

    stored = next(iter(credentials.credentials.values())).password_hash
    assert "m=19456" in stored


def test_sign_in_keeps_a_current_hash() -> None:
    service, _, credentials = make_service()
    service.sign_up("Ada", "ada@example.com", PASSWORD)
    before = next(iter(credentials.credentials.values())).password_hash

    service.sign_in("ada@example.com", PASSWORD)

    assert next(iter(credentials.credentials.values())).password_hash == before


def test_sign_out_revokes_the_session() -> None:
    service, _, _, sessions = build_service()
    issued = service.sign_up("Ada", "ada@example.com", PASSWORD)

    service.sign_out(issued.token)

    with pytest.raises(InvalidSessionError):
        sessions.authenticate(issued.token)


def test_sign_in_refuses_after_the_attempt_limit() -> None:
    service, _, _ = make_service()
    service.sign_up("Ada", "ada@example.com", PASSWORD)
    for _ in range(3):
        with pytest.raises(InvalidCredentialsError):
            service.sign_in("ada@example.com", "wrong password")

    with pytest.raises(RateLimitedError):
        service.sign_in("ada@example.com", PASSWORD)


def test_sign_in_rate_limit_is_separate_per_client() -> None:
    service, _, _ = make_service()
    service.sign_up("Ada", "ada@example.com", PASSWORD)
    for _ in range(3):
        with pytest.raises(InvalidCredentialsError):
            service.sign_in("ada@example.com", "wrong password", client_key="10.0.0.1")

    signed_in = service.sign_in("ada@example.com", PASSWORD, client_key="10.0.0.2")

    assert "HttpOnly" in signed_in.cookie.set_header()


def test_change_password_switches_the_working_password() -> None:
    service, _, _ = make_service()
    issued = service.sign_up("Ada", "ada@example.com", PASSWORD)

    service.change_password(issued.session.user_id, PASSWORD, "a new correct horse")

    with pytest.raises(InvalidCredentialsError):
        service.sign_in("ada@example.com", PASSWORD)
    assert service.sign_in("ada@example.com", "a new correct horse").token


def test_change_password_refuses_a_wrong_current_password() -> None:
    service, _, credentials = make_service()
    issued = service.sign_up("Ada", "ada@example.com", PASSWORD)
    before = next(iter(credentials.credentials.values())).password_hash

    with pytest.raises(InvalidCredentialsError):
        service.change_password(issued.session.user_id, "wrong password", "a new correct horse")

    assert next(iter(credentials.credentials.values())).password_hash == before


def test_change_password_refuses_a_weak_new_password() -> None:
    service, _, credentials = make_service()
    issued = service.sign_up("Ada", "ada@example.com", PASSWORD)
    before = next(iter(credentials.credentials.values())).password_hash

    with pytest.raises(WeakPasswordError):
        service.change_password(issued.session.user_id, PASSWORD, "short")

    assert next(iter(credentials.credentials.values())).password_hash == before


def test_change_password_refuses_a_user_without_a_credential() -> None:
    service, users, _ = make_service()
    users.add(make_user(NOW, user_id="oauth-user"))

    with pytest.raises(InvalidCredentialsError):
        service.change_password("oauth-user", PASSWORD, "a new correct horse")
