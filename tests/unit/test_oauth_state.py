"""An OAuth state is hashed, single use, bound to one provider and expiring."""

from datetime import UTC, datetime, timedelta

import pytest
from nexy_auth.errors import InvalidTokenError, TokenExpiredError
from nexy_auth.oauth_state import OAuthStates

from fakes import FakeClock, InMemoryOAuthStateStore

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
LIFETIME = timedelta(minutes=10)


def make_states() -> tuple[OAuthStates, InMemoryOAuthStateStore, FakeClock]:
    store = InMemoryOAuthStateStore()
    clock = FakeClock(NOW)
    return OAuthStates(store=store, clock=clock, lifetime=LIFETIME), store, clock


def test_issue_stores_a_digest_not_the_value() -> None:
    states, store, _ = make_states()

    value = states.issue("github")

    stored = next(iter(store.states.values()))
    assert stored.state_digest != value
    assert stored.provider == "github"
    assert stored.expires_at == NOW + LIFETIME


def test_consume_returns_the_record_and_removes_it() -> None:
    states, store, _ = make_states()
    value = states.issue("github")

    record = states.consume(value, "github")

    assert record.provider == "github"
    assert store.states == {}
    with pytest.raises(InvalidTokenError):
        states.consume(value, "github")


def test_consume_refuses_an_unknown_state() -> None:
    states, _, _ = make_states()

    with pytest.raises(InvalidTokenError):
        states.consume("unknown", "github")


def test_consume_refuses_a_non_ascii_state_without_crashing() -> None:
    states, _, _ = make_states()

    with pytest.raises(InvalidTokenError):
        states.consume("state-\u00e9", "github")


def test_consume_refuses_another_provider_without_spending_the_state() -> None:
    states, store, _ = make_states()
    value = states.issue("github")

    with pytest.raises(InvalidTokenError):
        states.consume(value, "google")

    assert len(store.states) == 1


def test_consume_refuses_an_expired_state_and_removes_it() -> None:
    states, store, clock = make_states()
    value = states.issue("github")
    clock.advance(LIFETIME)

    with pytest.raises(TokenExpiredError):
        states.consume(value, "github")

    assert store.states == {}
