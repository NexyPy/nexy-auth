"""An OAuth identity finds or creates one user and opens a session."""

from datetime import UTC, datetime

import pytest
from nexy_auth.errors import EmailNotVerifiedError
from nexy_auth.oauth import OAuthIdentity
from nexy_auth.oauth_sign_in import OAuthSignIn
from nexy_auth.session import SessionService

from fakes import FakeClock, InMemoryOAuthAccountStore, InMemorySessionStore, InMemoryUserStore

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def make_service() -> tuple[
    OAuthSignIn, InMemoryUserStore, InMemoryOAuthAccountStore, SessionService
]:
    clock = FakeClock(NOW)
    users = InMemoryUserStore()
    accounts = InMemoryOAuthAccountStore()
    sessions = SessionService(store=InMemorySessionStore(), clock=clock)
    return (
        OAuthSignIn(users=users, accounts=accounts, sessions=sessions, clock=clock),
        users,
        accounts,
        sessions,
    )


def identity(
    subject: str = "subject-1",
    email: str = "ada@example.com",
    email_verified: bool = True,
    name: str | None = "Ada",
) -> OAuthIdentity:
    return OAuthIdentity(
        provider="github",
        subject=subject,
        email=email,
        email_verified=email_verified,
        name=name,
    )


def test_a_new_identity_creates_a_user_and_an_account() -> None:
    service, users, accounts, sessions = make_service()

    issued = service.sign_in(identity())

    user = next(iter(users.users.values()))
    assert user.email == "ada@example.com"
    assert user.email_verified is True
    assert user.name == "Ada"
    assert next(iter(accounts.accounts.values())).user_id == user.id
    assert sessions.authenticate(issued.token).user_id == user.id


def test_a_known_account_reuses_its_user() -> None:
    service, users, accounts, _ = make_service()
    first = service.sign_in(identity())

    second = service.sign_in(identity())

    assert second.session.user_id == first.session.user_id
    assert len(users.users) == 1
    assert len(accounts.accounts) == 1


def test_a_verified_identity_links_to_an_existing_user() -> None:
    service, users, accounts, _ = make_service()
    first = service.sign_in(identity())

    linked = service.sign_in(identity(subject="subject-2", email="ADA@example.com"))

    assert linked.session.user_id == first.session.user_id
    assert len(users.users) == 1
    assert len(accounts.accounts) == 2


def test_an_unverified_identity_never_takes_over_an_existing_user() -> None:
    service, users, accounts, _ = make_service()
    service.sign_in(identity())

    with pytest.raises(EmailNotVerifiedError):
        service.sign_in(identity(subject="subject-2", email_verified=False))

    assert len(users.users) == 1
    assert len(accounts.accounts) == 1


def test_a_new_identity_without_a_name_uses_its_email() -> None:
    service, users, _, _ = make_service()

    service.sign_in(identity(name=None))

    assert next(iter(users.users.values())).name == "ada@example.com"


def test_a_new_unverified_identity_keeps_the_email_unverified() -> None:
    service, users, _, _ = make_service()

    service.sign_in(identity(email_verified=False))

    assert next(iter(users.users.values())).email_verified is False
