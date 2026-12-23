"""A session lives as long as its stored row, and the cookie never leaks it."""

from datetime import UTC, datetime, timedelta

import pytest
from nexy_auth.errors import InvalidSessionError, SessionExpiredError
from nexy_auth.models import SessionToken
from nexy_auth.session import SessionService

from fakes import FakeClock, InMemorySessionStore

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
LIFETIME = timedelta(days=7)
UPDATE_AGE = timedelta(days=1)


def make_service(
    secure_cookie: bool = True,
) -> tuple[SessionService, InMemorySessionStore, FakeClock]:
    store = InMemorySessionStore()
    clock = FakeClock(NOW)
    service = SessionService(
        store=store,
        clock=clock,
        lifetime=LIFETIME,
        update_age=UPDATE_AGE,
        secure_cookie=secure_cookie,
    )
    return service, store, clock


def test_start_stores_the_session_under_a_digest_not_the_token() -> None:
    service, store, _ = make_service()

    issued = service.start("user-1")
    stored = store.find_by_digest(SessionToken.from_value(issued.token).digest)

    assert stored is not None
    assert stored.token_digest != issued.token
    assert stored.user_id == "user-1"
    assert stored.expires_at == NOW + LIFETIME


def test_start_cookie_is_httponly_lax_and_secure() -> None:
    service, _, _ = make_service()

    header = service.start("user-1").cookie.set_header()

    assert header.startswith("nexy_auth.session_token=")
    assert "HttpOnly" in header
    assert "SameSite=Lax" in header
    assert "Path=/" in header
    assert "Secure" in header


def test_start_omits_secure_when_the_cookie_is_not_secure() -> None:
    service, _, _ = make_service(secure_cookie=False)

    header = service.start("user-1").cookie.set_header()

    assert "Secure" not in header


def test_clear_cookie_expires_immediately() -> None:
    service, _, _ = make_service()

    header = service.start("user-1").cookie.clear_header()

    assert "Max-Age=0" in header
    assert "HttpOnly" in header


def test_authenticate_returns_a_live_session() -> None:
    service, _, _ = make_service()
    issued = service.start("user-1")

    session = service.authenticate(issued.token)

    assert session.user_id == "user-1"


def test_authenticate_refuses_an_unknown_token() -> None:
    service, _, _ = make_service()

    with pytest.raises(InvalidSessionError):
        service.authenticate("unknown-token")


def test_authenticate_refuses_a_non_ascii_token_without_crashing() -> None:
    service, _, _ = make_service()

    with pytest.raises(InvalidSessionError):
        service.authenticate("token-\u00e9")


def test_authenticate_removes_an_expired_session() -> None:
    service, store, clock = make_service()
    issued = service.start("user-1")
    clock.advance(LIFETIME + timedelta(seconds=1))

    with pytest.raises(SessionExpiredError):
        service.authenticate(issued.token)

    assert store.sessions == {}


def test_authenticate_slides_the_expiry_after_the_update_age() -> None:
    service, _, clock = make_service()
    issued = service.start("user-1")
    clock.advance(UPDATE_AGE)

    session = service.authenticate(issued.token)

    assert session.last_used_at == NOW + UPDATE_AGE
    assert session.expires_at == NOW + UPDATE_AGE + LIFETIME


def test_authenticate_keeps_the_timestamp_before_the_update_age() -> None:
    service, _, clock = make_service()
    issued = service.start("user-1")
    clock.advance(timedelta(hours=1))

    session = service.authenticate(issued.token)

    assert session.last_used_at == NOW
    assert session.expires_at == NOW + LIFETIME


def test_rotate_replaces_the_token_and_the_old_one_stops_working() -> None:
    service, _, _ = make_service()
    issued = service.start("user-1")

    rotated = service.rotate(issued.token)

    with pytest.raises(InvalidSessionError):
        service.authenticate(issued.token)
    assert service.authenticate(rotated.token).user_id == "user-1"


def test_revoke_removes_the_session() -> None:
    service, store, _ = make_service()
    issued = service.start("user-1")

    service.revoke(issued.token)

    assert store.sessions == {}
    with pytest.raises(InvalidSessionError):
        service.authenticate(issued.token)


def test_revoke_of_an_unknown_token_changes_nothing() -> None:
    service, store, _ = make_service()

    service.revoke("unknown-token")

    assert store.sessions == {}


def test_list_active_returns_live_sessions_most_recent_first() -> None:
    service, _, clock = make_service()
    first = service.start("user-1")
    clock.advance(timedelta(days=2))
    second = service.start("user-1")
    clock.advance(timedelta(days=2))
    service.authenticate(first.token)

    active = service.list_active("user-1")

    assert [row.id for row in active] == [first.session.id, second.session.id]


def test_list_active_drops_an_expired_session() -> None:
    service, _, clock = make_service()
    service.start("user-1")
    clock.advance(LIFETIME + timedelta(seconds=1))

    assert service.list_active("user-1") == []


def test_list_active_never_returns_another_user_s_session() -> None:
    service, _, _ = make_service()
    service.start("user-1")
    other = service.start("user-2")

    active = service.list_active("user-1")

    assert [row.user_id for row in active] == ["user-1"]
    assert other.session.id not in [row.id for row in active]


def test_list_active_is_empty_without_sessions() -> None:
    service, _, _ = make_service()

    assert service.list_active("nobody") == []


def test_revoke_by_id_removes_one_session_of_the_user() -> None:
    service, store, _ = make_service()
    first = service.start("user-1")
    service.start("user-1")

    service.revoke_by_id("user-1", first.session.id)

    assert first.session.id not in store.sessions
    assert len(store.sessions) == 1


def test_revoke_by_id_refuses_an_unknown_id() -> None:
    service, _, _ = make_service()

    with pytest.raises(InvalidSessionError):
        service.revoke_by_id("user-1", "unknown")


def test_revoke_by_id_never_removes_another_user_s_session() -> None:
    service, store, _ = make_service()
    other = service.start("user-2")

    with pytest.raises(InvalidSessionError):
        service.revoke_by_id("user-1", other.session.id)

    assert other.session.id in store.sessions


def test_revoke_others_keeps_only_the_given_session() -> None:
    service, store, _ = make_service()
    kept = service.start("user-1")
    service.start("user-1")
    service.start("user-1")

    service.revoke_others("user-1", keep=kept.session.id)

    assert list(store.sessions) == [kept.session.id]
