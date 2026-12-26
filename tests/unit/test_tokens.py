"""A one-time token works once, for one purpose, and never past its expiry."""

from datetime import UTC, datetime, timedelta

import pytest
from nexy_auth.errors import InvalidTokenError, TokenExpiredError
from nexy_auth.models import VerificationPurpose
from nexy_auth.tokens import OneTimeTokens

from fakes import FakeClock, InMemoryVerificationTokenStore

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
LIFETIME = timedelta(hours=1)


def make_tokens() -> tuple[OneTimeTokens, InMemoryVerificationTokenStore, FakeClock]:
    store = InMemoryVerificationTokenStore()
    clock = FakeClock(NOW)
    return OneTimeTokens(store=store, clock=clock, lifetime=LIFETIME), store, clock


def test_issue_stores_a_digest_not_the_value() -> None:
    tokens, store, _ = make_tokens()

    value = tokens.issue("user-1", VerificationPurpose.PASSWORD_RESET)

    stored = next(iter(store.tokens.values()))
    assert stored.token_digest != value
    assert stored.user_id == "user-1"
    assert stored.purpose is VerificationPurpose.PASSWORD_RESET
    assert stored.expires_at == NOW + LIFETIME


def test_issue_replaces_older_tokens_of_the_same_user_and_purpose() -> None:
    tokens, store, _ = make_tokens()
    first = tokens.issue("user-1", VerificationPurpose.PASSWORD_RESET)

    tokens.issue("user-1", VerificationPurpose.PASSWORD_RESET)

    assert len(store.tokens) == 1
    with pytest.raises(InvalidTokenError):
        tokens.consume(first, VerificationPurpose.PASSWORD_RESET)


def test_consume_returns_the_record_and_removes_it() -> None:
    tokens, store, _ = make_tokens()
    value = tokens.issue("user-1", VerificationPurpose.EMAIL_VERIFICATION)

    record = tokens.consume(value, VerificationPurpose.EMAIL_VERIFICATION)

    assert record.user_id == "user-1"
    assert store.tokens == {}
    with pytest.raises(InvalidTokenError):
        tokens.consume(value, VerificationPurpose.EMAIL_VERIFICATION)


def test_consume_refuses_an_unknown_token() -> None:
    tokens, _, _ = make_tokens()

    with pytest.raises(InvalidTokenError):
        tokens.consume("unknown", VerificationPurpose.EMAIL_VERIFICATION)


def test_consume_refuses_a_non_ascii_token_without_crashing() -> None:
    tokens, _, _ = make_tokens()

    with pytest.raises(InvalidTokenError):
        tokens.consume("token-\u00e9", VerificationPurpose.EMAIL_VERIFICATION)


def test_consume_refuses_another_purpose_without_spending_the_token() -> None:
    tokens, store, _ = make_tokens()
    value = tokens.issue("user-1", VerificationPurpose.EMAIL_VERIFICATION)

    with pytest.raises(InvalidTokenError):
        tokens.consume(value, VerificationPurpose.PASSWORD_RESET)

    assert len(store.tokens) == 1


def test_consume_refuses_an_expired_token_and_removes_it() -> None:
    tokens, store, clock = make_tokens()
    value = tokens.issue("user-1", VerificationPurpose.EMAIL_VERIFICATION)
    clock.advance(LIFETIME)

    with pytest.raises(TokenExpiredError):
        tokens.consume(value, VerificationPurpose.EMAIL_VERIFICATION)

    assert store.tokens == {}
