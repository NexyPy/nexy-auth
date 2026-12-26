"""The SQLite stores keep every row the domain writes, and nothing hostile escapes its column."""

import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from nexy_auth.email_password import EmailPasswordService
from nexy_auth.models import (
    Credential,
    OAuthAccount,
    OAuthState,
    Session,
    SignInCode,
    User,
    VerificationPurpose,
    VerificationToken,
)
from nexy_auth.password import Argon2idHasher
from nexy_auth.rate_limit import FixedWindowRateLimiter
from nexy_auth.session import SessionService
from nexy_auth.sqlite_stores import SqliteAuthStores

from fakes import FakeClock

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
NAIVE_NOW = NOW.replace(tzinfo=None)
HOSTILE = "x'); DROP TABLE users; --"


@pytest.fixture
def stores(tmp_path: Path) -> SqliteAuthStores:
    return SqliteAuthStores(tmp_path / "auth.db")


def make_user(user_id: str = "user-1", email: str = "a@example.com") -> User:
    return User(
        id=user_id,
        name="Ada",
        email=email,
        email_verified=True,
        image=None,
        created_at=NOW,
        updated_at=NOW,
    )


def make_session_row() -> Session:
    return Session(
        id="session-1",
        user_id="user-1",
        token_digest="digest-1",
        created_at=NOW,
        expires_at=NOW + timedelta(days=7),
        last_used_at=NOW,
    )


def make_token(
    purpose: VerificationPurpose = VerificationPurpose.PASSWORD_RESET,
) -> VerificationToken:
    return VerificationToken(
        id="token-1",
        user_id="user-1",
        purpose=purpose,
        token_digest="token-digest",
        created_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )


def make_code() -> SignInCode:
    return SignInCode(
        id="code-1",
        user_id="user-1",
        email="a@example.com",
        code_hash="code-hash",
        attempts=0,
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
    )


def make_account() -> OAuthAccount:
    return OAuthAccount(
        id="account-1",
        user_id="user-1",
        provider="github",
        subject="subject-1",
        created_at=NOW,
    )


def make_state() -> OAuthState:
    return OAuthState(
        id="state-1",
        provider="google",
        state_digest="state-digest",
        created_at=NOW,
        expires_at=NOW + timedelta(minutes=10),
    )


def test_user_add_then_find_by_id_returns_the_row(stores: SqliteAuthStores) -> None:
    stores.users.add(make_user())

    assert stores.users.find_by_id("user-1") == make_user()


def test_user_find_by_email_returns_the_row(stores: SqliteAuthStores) -> None:
    stores.users.add(make_user())

    assert stores.users.find_by_email("a@example.com") == make_user()


def test_user_find_by_id_missing_returns_none(stores: SqliteAuthStores) -> None:
    assert stores.users.find_by_id("nobody") is None


def test_user_find_by_email_missing_returns_none(stores: SqliteAuthStores) -> None:
    assert stores.users.find_by_email("nobody@example.com") is None


def test_user_update_replaces_the_row(stores: SqliteAuthStores) -> None:
    stores.users.add(make_user())
    stores.users.update(replace(make_user(), name="Grace", email_verified=False))

    assert stores.users.find_by_id("user-1") == replace(
        make_user(), name="Grace", email_verified=False
    )


def test_user_add_duplicate_id_raises(stores: SqliteAuthStores) -> None:
    stores.users.add(make_user())

    with pytest.raises(sqlite3.IntegrityError):
        stores.users.add(make_user(email="other@example.com"))


def test_user_naive_datetime_round_trips(stores: SqliteAuthStores) -> None:
    naive = replace(make_user(), created_at=NAIVE_NOW, updated_at=NAIVE_NOW)
    stores.users.add(naive)

    assert stores.users.find_by_id("user-1") == naive


def test_user_hostile_id_is_stored_as_a_literal(stores: SqliteAuthStores) -> None:
    hostile = make_user(user_id=HOSTILE, email=HOSTILE)
    stores.users.add(hostile)

    assert stores.users.find_by_id(HOSTILE) == hostile
    assert stores.users.find_by_email(HOSTILE) == hostile


def test_credential_find_by_user_returns_the_row(stores: SqliteAuthStores) -> None:
    credential = Credential(id="credential-1", user_id="user-1", password_hash="hash-1")
    stores.credentials.add(credential)

    assert stores.credentials.find_by_user_id("user-1") == credential


def test_credential_find_missing_returns_none(stores: SqliteAuthStores) -> None:
    assert stores.credentials.find_by_user_id("nobody") is None


def test_credential_update_replaces_the_hash(stores: SqliteAuthStores) -> None:
    stores.credentials.add(Credential(id="c-1", user_id="user-1", password_hash="old"))
    stores.credentials.update(Credential(id="c-1", user_id="user-1", password_hash="new"))

    found = stores.credentials.find_by_user_id("user-1")

    assert found is not None
    assert found.password_hash == "new"


def test_credential_second_row_for_same_user_raises(stores: SqliteAuthStores) -> None:
    stores.credentials.add(Credential(id="c-1", user_id="user-1", password_hash="h"))

    with pytest.raises(sqlite3.IntegrityError):
        stores.credentials.add(Credential(id="c-2", user_id="user-1", password_hash="h"))


def test_session_find_by_digest_returns_the_row(stores: SqliteAuthStores) -> None:
    stores.sessions.add(make_session_row())

    assert stores.sessions.find_by_digest("digest-1") == make_session_row()


def test_session_find_by_digest_missing_returns_none(stores: SqliteAuthStores) -> None:
    assert stores.sessions.find_by_digest("missing") is None


def test_session_find_for_user_returns_only_that_user_rows(stores: SqliteAuthStores) -> None:
    own = make_session_row()
    other = replace(make_session_row(), id="session-2", user_id="user-2", token_digest="digest-2")
    stores.sessions.add(own)
    stores.sessions.add(other)

    assert stores.sessions.find_for_user("user-1") == [own]


def test_session_update_replaces_the_row(stores: SqliteAuthStores) -> None:
    stores.sessions.add(make_session_row())
    renewed = replace(make_session_row(), last_used_at=NOW + timedelta(days=1))
    stores.sessions.update(renewed)

    assert stores.sessions.find_by_digest("digest-1") == renewed


def test_session_remove_deletes_the_row(stores: SqliteAuthStores) -> None:
    stores.sessions.add(make_session_row())
    stores.sessions.remove("session-1")

    assert stores.sessions.find_by_digest("digest-1") is None


def test_session_remove_for_user_deletes_only_that_user_rows(stores: SqliteAuthStores) -> None:
    stores.sessions.add(make_session_row())
    other = replace(make_session_row(), id="session-2", user_id="user-2", token_digest="digest-2")
    stores.sessions.add(other)
    stores.sessions.remove_for_user("user-1")

    assert stores.sessions.find_by_digest("digest-2") == other


def test_token_find_by_digest_returns_the_row_with_its_purpose(stores: SqliteAuthStores) -> None:
    stores.tokens.add(make_token())

    assert stores.tokens.find_by_digest("token-digest") == make_token()


def test_token_find_by_digest_missing_returns_none(stores: SqliteAuthStores) -> None:
    assert stores.tokens.find_by_digest("missing") is None


def test_token_remove_deletes_the_row(stores: SqliteAuthStores) -> None:
    stores.tokens.add(make_token())
    stores.tokens.remove("token-1")

    assert stores.tokens.find_by_digest("token-digest") is None


def test_token_remove_for_user_deletes_only_that_purpose(stores: SqliteAuthStores) -> None:
    stores.tokens.add(make_token())
    keep = replace(
        make_token(),
        id="token-2",
        token_digest="other-digest",
        purpose=VerificationPurpose.EMAIL_VERIFICATION,
    )
    stores.tokens.add(keep)
    stores.tokens.remove_for_user("user-1", VerificationPurpose.PASSWORD_RESET)

    assert stores.tokens.find_by_digest("other-digest") == keep


def test_token_hostile_digest_is_stored_as_a_literal(stores: SqliteAuthStores) -> None:
    hostile = replace(make_token(), token_digest=HOSTILE)
    stores.tokens.add(hostile)

    assert stores.tokens.find_by_digest(HOSTILE) == hostile


def test_code_find_by_email_returns_the_row(stores: SqliteAuthStores) -> None:
    stores.codes.add(make_code())

    assert stores.codes.find_by_email("a@example.com") == make_code()


def test_code_find_missing_email_returns_none(stores: SqliteAuthStores) -> None:
    assert stores.codes.find_by_email("nobody@example.com") is None


def test_code_update_replaces_the_row(stores: SqliteAuthStores) -> None:
    stores.codes.add(make_code())
    stores.codes.update(replace(make_code(), attempts=2))

    assert stores.codes.find_by_email("a@example.com") == replace(make_code(), attempts=2)


def test_code_remove_deletes_the_row(stores: SqliteAuthStores) -> None:
    stores.codes.add(make_code())
    stores.codes.remove("code-1")

    assert stores.codes.find_by_email("a@example.com") is None


def test_code_remove_for_email_deletes_the_row(stores: SqliteAuthStores) -> None:
    stores.codes.add(make_code())
    stores.codes.remove_for_email("a@example.com")

    assert stores.codes.find_by_email("a@example.com") is None


def test_code_second_row_for_same_email_raises(stores: SqliteAuthStores) -> None:
    stores.codes.add(make_code())

    with pytest.raises(sqlite3.IntegrityError):
        stores.codes.add(replace(make_code(), id="code-2"))


def test_oauth_account_find_returns_the_row(stores: SqliteAuthStores) -> None:
    stores.oauth_accounts.add(make_account())

    assert stores.oauth_accounts.find("github", "subject-1") == make_account()


def test_oauth_account_find_missing_returns_none(stores: SqliteAuthStores) -> None:
    assert stores.oauth_accounts.find("github", "missing") is None


def test_oauth_account_second_row_for_same_subject_raises(stores: SqliteAuthStores) -> None:
    stores.oauth_accounts.add(make_account())

    with pytest.raises(sqlite3.IntegrityError):
        stores.oauth_accounts.add(replace(make_account(), id="account-2"))


def test_oauth_state_find_by_digest_returns_the_row(stores: SqliteAuthStores) -> None:
    stores.oauth_states.add(make_state())

    assert stores.oauth_states.find_by_digest("state-digest") == make_state()


def test_oauth_state_remove_deletes_the_row(stores: SqliteAuthStores) -> None:
    stores.oauth_states.add(make_state())
    stores.oauth_states.remove("state-1")

    assert stores.oauth_states.find_by_digest("state-digest") is None


def test_oauth_state_hostile_digest_is_bound_not_interpolated(stores: SqliteAuthStores) -> None:
    hostile = replace(make_state(), state_digest=HOSTILE)
    stores.oauth_states.add(hostile)

    assert stores.oauth_states.find_by_digest(HOSTILE) == hostile


def test_schema_creates_the_seven_auth_tables(tmp_path: Path) -> None:
    db_path = tmp_path / "auth.db"
    SqliteAuthStores(db_path)

    with closing(sqlite3.connect(db_path)) as connection:
        names = {
            row[0]
            for row in connection.execute("select name from sqlite_master where type = 'table'")
        }
    assert names == {
        "users",
        "credentials",
        "sessions",
        "verification_tokens",
        "sign_in_codes",
        "oauth_accounts",
        "oauth_states",
    }


def test_memory_database_is_refused() -> None:
    with pytest.raises(ValueError, match="database file"):
        SqliteAuthStores(":memory:")


def test_stores_keep_rows_between_instances(tmp_path: Path) -> None:
    db_path = tmp_path / "auth.db"
    SqliteAuthStores(db_path).users.add(make_user())

    assert SqliteAuthStores(db_path).users.find_by_id("user-1") == make_user()


def test_sign_up_and_sign_in_over_sqlite_stores_open_a_session(
    stores: SqliteAuthStores,
) -> None:
    clock = FakeClock(NOW)
    sessions = SessionService(store=stores.sessions, clock=clock)
    service = EmailPasswordService(
        users=stores.users,
        credentials=stores.credentials,
        sessions=sessions,
        hasher=Argon2idHasher(),
        clock=clock,
        limiter=FixedWindowRateLimiter(clock),
    )

    issued = service.sign_up("Ada", "ada@example.com", "correct horse battery")
    user = stores.users.find_by_email("ada@example.com")

    assert user is not None
    assert sessions.authenticate(issued.token).user_id == user.id
    again = service.sign_in("ada@example.com", "correct horse battery")
    assert sessions.authenticate(again.token).user_id == user.id
