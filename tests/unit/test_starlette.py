"""Starlette handlers and middlewares for nexy-auth."""

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from nexy_auth.email_password import EmailPasswordService
from nexy_auth.endpoints import Auth
from nexy_auth.models import Session
from nexy_auth.oauth import OAuthIdentity
from nexy_auth.oauth_sign_in import OAuthSignIn
from nexy_auth.oauth_state import OAuthStates
from nexy_auth.password import Argon2idHasher
from nexy_auth.password_reset import PasswordResetService
from nexy_auth.passwordless import PasswordlessSignIn
from nexy_auth.rate_limit import FixedWindowRateLimiter
from nexy_auth.session import SessionService
from nexy_auth.starlette import (
    AuthBackend,
    AuthUser,
    make_handlers,
    make_oauth_callback,
    session_config,
)
from nexy_auth.tokens import OneTimeTokens
from nexy_auth.verification import EmailVerificationService
from starlette.requests import Request

from fakes import (
    FakeClock,
    InMemoryCredentialStore,
    InMemoryOAuthAccountStore,
    InMemoryOAuthStateStore,
    InMemorySessionStore,
    InMemorySignInCodeStore,
    InMemoryUserStore,
    InMemoryVerificationTokenStore,
    RecordingMailer,
)

ORIGIN = "https://app.example.com"
PASSWORD = "correct horse battery staple"
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
HASHER = Argon2idHasher(memory_cost_kib=8192, time_cost=1)


class StubProvider:
    """A minimal OAuth provider for tests."""

    name = "stub"

    def authorization_url(self, _state: str, _code_challenge: str) -> str:
        return "https://example.com/authorize"

    def exchange_code(self, _code: str, _code_verifier: str) -> OAuthIdentity:
        return OAuthIdentity(
            provider=self.name,
            subject="sub-1",
            email="ada@example.com",
            email_verified=True,
            name="Ada",
        )


def make_auth() -> Auth:
    """Build an Auth service graph backed by in-memory stores."""
    clock = FakeClock(NOW)
    users = InMemoryUserStore()
    credentials = InMemoryCredentialStore()
    sessions_store = InMemorySessionStore()
    tokens_store = InMemoryVerificationTokenStore()
    codes_store = InMemorySignInCodeStore()
    accounts_store = InMemoryOAuthAccountStore()
    states_store = InMemoryOAuthStateStore()
    mailer = RecordingMailer()

    sessions = SessionService(store=sessions_store, clock=clock)
    tokens = OneTimeTokens(store=tokens_store, clock=clock, lifetime=timedelta(hours=1))

    return Auth(
        users=users,
        email_password=EmailPasswordService(
            users=users,
            credentials=credentials,
            sessions=sessions,
            hasher=HASHER,
            clock=clock,
            limiter=FixedWindowRateLimiter(clock),
        ),
        sessions=sessions,
        verification=EmailVerificationService(
            users=users, tokens=tokens, mailer=mailer, clock=clock
        ),
        password_reset=PasswordResetService(
            users=users,
            credentials=credentials,
            sessions=sessions,
            tokens=tokens,
            mailer=mailer,
            hasher=HASHER,
        ),
        providers={"stub": StubProvider()},
        oauth_states=OAuthStates(store=states_store, clock=clock),
        oauth_sign_in=OAuthSignIn(
            users=users,
            accounts=accounts_store,
            sessions=sessions,
            clock=clock,
        ),
        passwordless=PasswordlessSignIn(
            users=users,
            codes=codes_store,
            sessions=sessions,
            mailer=mailer,
            hasher=HASHER,
            clock=clock,
            limiter=FixedWindowRateLimiter(clock),
        ),
    )


def _request(
    method: str = "POST",
    path: str = "/sign-up/email",
    body: bytes = b"",
    cookies: dict[str, str] | None = None,
) -> Request:
    """Build a Starlette request with a body and optional cookies."""
    headers: list[tuple[str, str]] = []
    if cookies:
        headers.append(("cookie", "; ".join(f"{k}={v}" for k, v in cookies.items())))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": [(k.encode(), v.encode()) for k, v in headers],
        "query_string": b"",
        "client": ("127.0.0.1", 1234),
        "server": ("testserver", 80),
    }

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(scope, receive=receive)


def test_make_handlers_returns_all_endpoints() -> None:
    auth = make_auth()
    handlers = make_handlers(auth)

    assert set(handlers) == {
        "sign_up",
        "sign_in",
        "sign_out",
        "get_session",
        "list_sessions",
        "send_verification_email",
        "verify_email",
        "request_password_reset",
        "reset_password",
        "change_password",
        "revoke_session",
        "send_verification_otp",
        "sign_in_email_otp",
        "sign_in_social",
    }


def test_make_oauth_callback_returns_handler() -> None:
    auth = make_auth()
    handler = make_oauth_callback(auth)

    assert callable(handler)


def test_session_config_returns_options() -> None:
    options = session_config("secret-key", same_site="lax", https_only=True)

    assert options == {"secret_key": "secret-key", "same_site": "lax", "https_only": True}


def test_auth_user_properties() -> None:
    from nexy_auth.models import User

    user = User(
        id="user-1",
        name="Ada",
        email="ada@example.com",
        email_verified=True,
        image=None,
        created_at=NOW,
        updated_at=NOW,
    )
    wrapped = AuthUser(user)

    assert wrapped.is_authenticated is True
    assert wrapped.identity == "user-1"
    assert wrapped.display_name == "Ada"


def test_auth_user_display_name_empty_when_no_name() -> None:
    from nexy_auth.models import User

    user = User(
        id="user-1",
        name="",
        email="ada@example.com",
        email_verified=True,
        image=None,
        created_at=NOW,
        updated_at=NOW,
    )
    wrapped = AuthUser(user)

    assert wrapped.display_name == ""


def test_auth_backend_returns_none_without_cookie() -> None:
    auth = make_auth()
    backend = AuthBackend(auth)

    result = asyncio.run(backend.authenticate(_request(method="GET", path="/")))

    assert result is None


def test_auth_backend_returns_none_with_invalid_session() -> None:
    auth = make_auth()
    backend = AuthBackend(auth)

    result = asyncio.run(
        backend.authenticate(
            _request(method="GET", path="/", cookies={"nexy_auth.session_token": "bad-token"})
        )
    )

    assert result is None


def test_auth_backend_returns_user_with_valid_session() -> None:
    auth = make_auth()
    backend = AuthBackend(auth)

    issued = auth.email_password.sign_up("Ada", "ada@example.com", PASSWORD)
    credentials, user = asyncio.run(
        backend.authenticate(
            _request(
                method="GET",
                path="/",
                cookies={"nexy_auth.session_token": issued.token},
            )
        )
    )

    assert credentials.scopes == ["authenticated"]
    assert user.identity == issued.session.user_id
    assert user.display_name == "Ada"


def test_auth_backend_returns_none_when_user_missing() -> None:
    from nexy_auth.session import SessionToken

    clock = FakeClock(NOW)
    users = InMemoryUserStore()
    credentials = InMemoryCredentialStore()
    sessions_store = InMemorySessionStore()
    mailer = RecordingMailer()

    sessions = SessionService(store=sessions_store, clock=clock)
    tokens = OneTimeTokens(
        store=InMemoryVerificationTokenStore(),
        clock=clock,
        lifetime=timedelta(hours=1),
    )

    auth = Auth(
        users=users,
        email_password=EmailPasswordService(
            users=users,
            credentials=credentials,
            sessions=sessions,
            hasher=HASHER,
            clock=clock,
            limiter=FixedWindowRateLimiter(clock),
        ),
        sessions=sessions,
        verification=EmailVerificationService(
            users=users,
            tokens=tokens,
            mailer=mailer,
            clock=clock,
        ),
        password_reset=PasswordResetService(
            users=users,
            credentials=credentials,
            sessions=sessions,
            tokens=tokens,
            mailer=mailer,
            hasher=HASHER,
        ),
        providers={"stub": StubProvider()},
        oauth_states=OAuthStates(store=InMemoryOAuthStateStore(), clock=clock),
        oauth_sign_in=OAuthSignIn(
            users=users,
            accounts=InMemoryOAuthAccountStore(),
            sessions=sessions,
            clock=clock,
        ),
        passwordless=PasswordlessSignIn(
            users=users,
            codes=InMemorySignInCodeStore(),
            sessions=sessions,
            mailer=mailer,
            hasher=HASHER,
            clock=clock,
            limiter=FixedWindowRateLimiter(clock),
        ),
    )

    token = SessionToken.generate()
    session = Session(
        id="session-1",
        user_id="missing-user",
        token_digest=token.digest,
        created_at=NOW,
        expires_at=NOW + timedelta(days=7),
        last_used_at=NOW,
    )
    sessions_store.add(session)

    backend = AuthBackend(auth)
    result = asyncio.run(
        backend.authenticate(
            _request(method="GET", path="/", cookies={"nexy_auth.session_token": token.value})
        )
    )
    assert result is None


def test_sign_up_handler_returns_response() -> None:
    auth = make_auth()
    handler = make_handlers(auth)["sign_up"]

    body = (
        b'{"name": "Ada", "email": "ada@example.com", "password": "correct horse battery staple"}'
    )
    response = asyncio.run(handler(_request(method="POST", path="/sign-up/email", body=body)))

    assert response.status_code == 200


def test_oauth_callback_handler_succeeds() -> None:
    auth = make_auth()
    handler = make_oauth_callback(auth)

    # Issue a state for the stub provider
    state_value = auth.oauth_states.issue("stub")

    body = b"code=auth-code&state=" + state_value.encode()
    cookies = {"nexy_auth.code_verifier": "verifier-1"}
    response = asyncio.run(
        handler(_request(method="POST", path="/callback/stub", body=body, cookies=cookies), "stub")
    )

    assert response.status_code == 200
