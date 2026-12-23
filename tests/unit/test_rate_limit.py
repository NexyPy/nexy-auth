"""The rate limiter counts per key, resets per window and stays bounded."""

from datetime import UTC, datetime, timedelta

from nexy_auth.rate_limit import FixedWindowRateLimiter

from fakes import FakeClock

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
WINDOW = timedelta(minutes=1)


def make_limiter(limit: int = 3, max_keys: int = 100) -> tuple[FixedWindowRateLimiter, FakeClock]:
    clock = FakeClock(NOW)
    limiter = FixedWindowRateLimiter(clock=clock, limit=limit, window=WINDOW, max_keys=max_keys)
    return limiter, clock


def test_allow_accepts_up_to_the_limit() -> None:
    limiter, _ = make_limiter()

    assert [limiter.allow("key") for _ in range(3)] == [True, True, True]


def test_allow_refuses_over_the_limit() -> None:
    limiter, _ = make_limiter()
    for _ in range(3):
        limiter.allow("key")

    assert limiter.allow("key") is False


def test_allow_starts_a_new_window_after_it_elapses() -> None:
    limiter, clock = make_limiter()
    for _ in range(3):
        limiter.allow("key")
    clock.advance(WINDOW)

    assert limiter.allow("key") is True


def test_allow_counts_each_key_separately() -> None:
    limiter, _ = make_limiter()
    for _ in range(3):
        limiter.allow("first")

    assert limiter.allow("second") is True


def test_allow_keeps_the_map_bounded_by_dropping_the_oldest_key() -> None:
    limiter, _ = make_limiter(limit=1, max_keys=2)
    limiter.allow("first")
    limiter.allow("second")
    limiter.allow("third")

    assert limiter.allow("first") is True
