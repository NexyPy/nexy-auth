"""The store ports backed by one SQLite database file.

The domain stays database-agnostic: it depends on the Protocols in
``ports.py``. This module is the concrete adapter a host application uses
when it has no ORM yet, built only on the standard library ``sqlite3``.

Every operation opens its own connection, so the stores are safe to share
between threads, and every value reaches SQL as a bound parameter, never
as interpolated text.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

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

SCHEMA = """
create table if not exists users (
    id text primary key,
    name text not null,
    email text not null unique,
    email_verified integer not null,
    image text,
    created_at text not null,
    updated_at text not null
);
create table if not exists credentials (
    id text primary key,
    user_id text not null unique,
    password_hash text not null
);
create table if not exists sessions (
    id text primary key,
    user_id text not null,
    token_digest text not null unique,
    created_at text not null,
    expires_at text not null,
    last_used_at text not null,
    ip_address text,
    user_agent text
);
create table if not exists verification_tokens (
    id text primary key,
    user_id text not null,
    purpose text not null,
    token_digest text not null unique,
    created_at text not null,
    expires_at text not null
);
create table if not exists sign_in_codes (
    id text primary key,
    user_id text not null,
    email text not null unique,
    code_hash text not null,
    attempts integer not null,
    created_at text not null,
    expires_at text not null
);
create table if not exists oauth_accounts (
    id text primary key,
    user_id text not null,
    provider text not null,
    subject text not null,
    created_at text not null,
    unique (provider, subject)
);
create table if not exists oauth_states (
    id text primary key,
    provider text not null,
    state_digest text not null unique,
    created_at text not null,
    expires_at text not null
);
create index if not exists sessions_user_id on sessions (user_id);
create index if not exists verification_tokens_user_id on verification_tokens (user_id);
"""


def _moment(value: datetime) -> str:
    """Store a datetime as ISO text, keeping aware and naive values distinct."""
    return value.isoformat()


def _parsed(value: str) -> datetime:
    """Read back a datetime stored by :func:`_moment`."""
    return datetime.fromisoformat(value)


def _connect(database: str) -> sqlite3.Connection:
    """Open one connection with rows readable by column name."""
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    return connection


def _user_from_row(row: sqlite3.Row) -> User:
    """Turn one users row into a User."""
    return User(
        id=row["id"],
        name=row["name"],
        email=row["email"],
        email_verified=bool(row["email_verified"]),
        image=row["image"],
        created_at=_parsed(row["created_at"]),
        updated_at=_parsed(row["updated_at"]),
    )


def _credential_from_row(row: sqlite3.Row) -> Credential:
    """Turn one credentials row into a Credential."""
    return Credential(id=row["id"], user_id=row["user_id"], password_hash=row["password_hash"])


def _session_from_row(row: sqlite3.Row) -> Session:
    """Turn one sessions row into a Session."""
    return Session(
        id=row["id"],
        user_id=row["user_id"],
        token_digest=row["token_digest"],
        created_at=_parsed(row["created_at"]),
        expires_at=_parsed(row["expires_at"]),
        last_used_at=_parsed(row["last_used_at"]),
        ip_address=row["ip_address"],
        user_agent=row["user_agent"],
    )


def _token_from_row(row: sqlite3.Row) -> VerificationToken:
    """Turn one verification_tokens row into a VerificationToken."""
    return VerificationToken(
        id=row["id"],
        user_id=row["user_id"],
        purpose=VerificationPurpose(row["purpose"]),
        token_digest=row["token_digest"],
        created_at=_parsed(row["created_at"]),
        expires_at=_parsed(row["expires_at"]),
    )


def _code_from_row(row: sqlite3.Row) -> SignInCode:
    """Turn one sign_in_codes row into a SignInCode."""
    return SignInCode(
        id=row["id"],
        user_id=row["user_id"],
        email=row["email"],
        code_hash=row["code_hash"],
        attempts=row["attempts"],
        created_at=_parsed(row["created_at"]),
        expires_at=_parsed(row["expires_at"]),
    )


def _account_from_row(row: sqlite3.Row) -> OAuthAccount:
    """Turn one oauth_accounts row into an OAuthAccount."""
    return OAuthAccount(
        id=row["id"],
        user_id=row["user_id"],
        provider=row["provider"],
        subject=row["subject"],
        created_at=_parsed(row["created_at"]),
    )


def _state_from_row(row: sqlite3.Row) -> OAuthState:
    """Turn one oauth_states row into an OAuthState."""
    return OAuthState(
        id=row["id"],
        provider=row["provider"],
        state_digest=row["state_digest"],
        created_at=_parsed(row["created_at"]),
        expires_at=_parsed(row["expires_at"]),
    )


class SqliteUserStore:
    """User rows in the users table."""

    def __init__(self, database: str) -> None:
        self._database = database

    def find_by_id(self, user_id: str) -> User | None:
        """Return the user with this id, or None."""
        with closing(_connect(self._database)) as connection:
            row = connection.execute("select * from users where id = ?", (user_id,)).fetchone()
        return _user_from_row(row) if row is not None else None

    def find_by_email(self, email: str) -> User | None:
        """Return the user with this email, or None."""
        with closing(_connect(self._database)) as connection:
            row = connection.execute("select * from users where email = ?", (email,)).fetchone()
        return _user_from_row(row) if row is not None else None

    def add(self, user: User) -> None:
        """Insert one user; a duplicate id or email raises IntegrityError."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "insert into users values (?, ?, ?, ?, ?, ?, ?)",
                (
                    user.id,
                    user.name,
                    user.email,
                    int(user.email_verified),
                    user.image,
                    _moment(user.created_at),
                    _moment(user.updated_at),
                ),
            )

    def update(self, user: User) -> None:
        """Replace the row with this user's values."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "update users set name = ?, email = ?, email_verified = ?, image = ?,"
                " created_at = ?, updated_at = ? where id = ?",
                (
                    user.name,
                    user.email,
                    int(user.email_verified),
                    user.image,
                    _moment(user.created_at),
                    _moment(user.updated_at),
                    user.id,
                ),
            )


class SqliteCredentialStore:
    """Password credential rows, one per user."""

    def __init__(self, database: str) -> None:
        self._database = database

    def find_by_user_id(self, user_id: str) -> Credential | None:
        """Return the credential of this user, or None."""
        with closing(_connect(self._database)) as connection:
            row = connection.execute(
                "select * from credentials where user_id = ?", (user_id,)
            ).fetchone()
        return _credential_from_row(row) if row is not None else None

    def add(self, credential: Credential) -> None:
        """Insert one credential; a second row for the user raises IntegrityError."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "insert into credentials values (?, ?, ?)",
                (credential.id, credential.user_id, credential.password_hash),
            )

    def update(self, credential: Credential) -> None:
        """Replace the credential row with this id."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "update credentials set user_id = ?, password_hash = ? where id = ?",
                (credential.user_id, credential.password_hash, credential.id),
            )


class SqliteSessionStore:
    """Session rows, looked up by the digest of their token."""

    def __init__(self, database: str) -> None:
        self._database = database

    def add(self, session: Session) -> None:
        """Insert one session row."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "insert into sessions values (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    session.id,
                    session.user_id,
                    session.token_digest,
                    _moment(session.created_at),
                    _moment(session.expires_at),
                    _moment(session.last_used_at),
                    session.ip_address,
                    session.user_agent,
                ),
            )

    def find_by_digest(self, token_digest: str) -> Session | None:
        """Return the session with this token digest, or None."""
        with closing(_connect(self._database)) as connection:
            row = connection.execute(
                "select * from sessions where token_digest = ?", (token_digest,)
            ).fetchone()
        return _session_from_row(row) if row is not None else None

    def find_for_user(self, user_id: str) -> list[Session]:
        """Return every session row of this user."""
        with closing(_connect(self._database)) as connection:
            rows = connection.execute(
                "select * from sessions where user_id = ?", (user_id,)
            ).fetchall()
        return [_session_from_row(row) for row in rows]

    def update(self, session: Session) -> None:
        """Replace the session row with this id."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "update sessions set user_id = ?, token_digest = ?, created_at = ?,"
                " expires_at = ?, last_used_at = ?, ip_address = ?, user_agent = ?"
                " where id = ?",
                (
                    session.user_id,
                    session.token_digest,
                    _moment(session.created_at),
                    _moment(session.expires_at),
                    _moment(session.last_used_at),
                    session.ip_address,
                    session.user_agent,
                    session.id,
                ),
            )

    def remove(self, session_id: str) -> None:
        """Delete the session row with this id."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute("delete from sessions where id = ?", (session_id,))

    def remove_for_user(self, user_id: str) -> None:
        """Delete every session row of this user."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute("delete from sessions where user_id = ?", (user_id,))


class SqliteVerificationTokenStore:
    """Single-use verification and reset tokens, stored as digests."""

    def __init__(self, database: str) -> None:
        self._database = database

    def add(self, token: VerificationToken) -> None:
        """Insert one token row."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "insert into verification_tokens values (?, ?, ?, ?, ?, ?)",
                (
                    token.id,
                    token.user_id,
                    token.purpose.value,
                    token.token_digest,
                    _moment(token.created_at),
                    _moment(token.expires_at),
                ),
            )

    def find_by_digest(self, token_digest: str) -> VerificationToken | None:
        """Return the token with this digest, or None."""
        with closing(_connect(self._database)) as connection:
            row = connection.execute(
                "select * from verification_tokens where token_digest = ?", (token_digest,)
            ).fetchone()
        return _token_from_row(row) if row is not None else None

    def remove(self, token_id: str) -> None:
        """Delete the token row with this id."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute("delete from verification_tokens where id = ?", (token_id,))

    def remove_for_user(self, user_id: str, purpose: VerificationPurpose) -> None:
        """Delete this user's tokens issued for one purpose."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "delete from verification_tokens where user_id = ? and purpose = ?",
                (user_id, purpose.value),
            )


class SqliteSignInCodeStore:
    """Passwordless sign-in codes, one pending row per email address."""

    def __init__(self, database: str) -> None:
        self._database = database

    def add(self, code: SignInCode) -> None:
        """Insert one code row; a second row for the address raises IntegrityError."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "insert into sign_in_codes values (?, ?, ?, ?, ?, ?, ?)",
                (
                    code.id,
                    code.user_id,
                    code.email,
                    code.code_hash,
                    code.attempts,
                    _moment(code.created_at),
                    _moment(code.expires_at),
                ),
            )

    def find_by_email(self, email: str) -> SignInCode | None:
        """Return the pending code for this address, or None."""
        with closing(_connect(self._database)) as connection:
            row = connection.execute(
                "select * from sign_in_codes where email = ?", (email,)
            ).fetchone()
        return _code_from_row(row) if row is not None else None

    def update(self, code: SignInCode) -> None:
        """Replace the code row with this id."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "update sign_in_codes set user_id = ?, email = ?, code_hash = ?,"
                " attempts = ?, created_at = ?, expires_at = ? where id = ?",
                (
                    code.user_id,
                    code.email,
                    code.code_hash,
                    code.attempts,
                    _moment(code.created_at),
                    _moment(code.expires_at),
                    code.id,
                ),
            )

    def remove(self, code_id: str) -> None:
        """Delete the code row with this id."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute("delete from sign_in_codes where id = ?", (code_id,))

    def remove_for_email(self, email: str) -> None:
        """Delete the pending code of this address."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute("delete from sign_in_codes where email = ?", (email,))


class SqliteOAuthAccountStore:
    """Provider identities linked to a user."""

    def __init__(self, database: str) -> None:
        self._database = database

    def find(self, provider: str, subject: str) -> OAuthAccount | None:
        """Return the linked account for this provider and subject, or None."""
        with closing(_connect(self._database)) as connection:
            row = connection.execute(
                "select * from oauth_accounts where provider = ? and subject = ?",
                (provider, subject),
            ).fetchone()
        return _account_from_row(row) if row is not None else None

    def add(self, account: OAuthAccount) -> None:
        """Insert one linked identity; a duplicate pair raises IntegrityError."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "insert into oauth_accounts values (?, ?, ?, ?, ?)",
                (
                    account.id,
                    account.user_id,
                    account.provider,
                    account.subject,
                    _moment(account.created_at),
                ),
            )


class SqliteOAuthStateStore:
    """Pending OAuth authorizations, stored as digests."""

    def __init__(self, database: str) -> None:
        self._database = database

    def add(self, state: OAuthState) -> None:
        """Insert one pending authorization."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute(
                "insert into oauth_states values (?, ?, ?, ?, ?)",
                (
                    state.id,
                    state.provider,
                    state.state_digest,
                    _moment(state.created_at),
                    _moment(state.expires_at),
                ),
            )

    def find_by_digest(self, state_digest: str) -> OAuthState | None:
        """Return the pending authorization with this digest, or None."""
        with closing(_connect(self._database)) as connection:
            row = connection.execute(
                "select * from oauth_states where state_digest = ?", (state_digest,)
            ).fetchone()
        return _state_from_row(row) if row is not None else None

    def remove(self, state_id: str) -> None:
        """Delete the pending authorization with this id."""
        with closing(_connect(self._database)) as connection, connection:
            connection.execute("delete from oauth_states where id = ?", (state_id,))


class SqliteAuthStores:
    """The seven store ports over one SQLite database file.

    The schema is created when the container is built, so a second
    container on the same file keeps the rows. ``:memory:`` is refused:
    each operation opens its own connection, and a memory database would
    vanish between two of them.
    """

    def __init__(self, path: str | Path) -> None:
        if str(path) == ":memory:":
            raise ValueError("SqliteAuthStores needs a database file path, not :memory:")
        database = str(path)
        self.users = SqliteUserStore(database)
        self.credentials = SqliteCredentialStore(database)
        self.sessions = SqliteSessionStore(database)
        self.tokens = SqliteVerificationTokenStore(database)
        self.codes = SqliteSignInCodeStore(database)
        self.oauth_accounts = SqliteOAuthAccountStore(database)
        self.oauth_states = SqliteOAuthStateStore(database)
        self._create_schema(database)

    @staticmethod
    def _create_schema(database: str) -> None:
        """Create the tables and indexes when they do not exist yet."""
        with closing(_connect(database)) as connection, connection:
            connection.executescript(SCHEMA)
