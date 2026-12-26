"""Every auth endpoint wired directly to its service graph.

Calls the endpoint functions in ``nexy_auth.endpoints`` directly with
framework-agnostic ``AuthRequest``/``AuthResponse``. No HTTP router involved.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from nexy_auth.email_password import EmailPasswordService
from nexy_auth.endpoints import (
    Auth,
    change_password,
    get_session,
    list_sessions,
    oauth_callback,
    request_password_reset,
    reset_password,
    revoke_session,
    send_verification_email,
    send_verification_otp,
    sign_in,
    sign_in_email_otp,
    sign_in_social,
    sign_out,
    sign_up,
    verify_email,
)
from nexy_auth.errors import (
    EmailAlreadyRegisteredError,
    InvalidCodeError,
    InvalidCredentialsError,
    InvalidEmailError,
    InvalidSessionError,
    InvalidTokenError,
    MissingFieldError,
    ProviderNotFoundError,
    UserNotFoundError,
    WeakPasswordError,
)
from nexy_auth.http import Request
from nexy_auth.models import VerificationPurpose
from nexy_auth.oauth import OAuthIdentity
from nexy_auth.oauth_sign_in import OAuthSignIn
from nexy_auth.oauth_state import OAuthStates
from nexy_auth.password import Argon2idHasher
from nexy_auth.password_reset import PasswordResetService
from nexy_auth.passwordless import PasswordlessSignIn
from nexy_auth.rate_limit import FixedWindowRateLimiter
from nexy_auth.session import SessionService
from nexy_auth.tokens import OneTimeTokens
from nexy_auth.verification import EmailVerificationService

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

PASSWORD = "correct horse battery staple"
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
HASHER = Argon2idHasher(memory_cost_kib=8192, time_cost=1)


def make_auth() -> Auth:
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
        providers={},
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


def _signed_in(auth) -> str:
    """Create a user via sign_up and a session, return the token."""
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))
    user = auth.users.find_by_email("a@b.com")
    issued = auth.sessions.start(user.id)
    return issued.token


def _req(method="POST", path="/", body=b"", cookies=None, query=None) -> Request:
    headers = []
    if cookies:
        headers.append(("cookie", "; ".join(f"{k}={v}" for k, v in cookies.items())))
    return Request(
        method=method,
        path=path,
        headers=dict(headers),
        body=body,
        query=query or {},
        client_address="127.0.0.1",
    )


def _json(d: dict) -> bytes:
    import json

    return json.dumps(d).encode()


class StubProvider:
    name = "stub"

    def authorization_url(self, _s: str, _c: str) -> str:
        return "https://example.com/authorize"

    def exchange_code(self, _c: str, _v: str) -> OAuthIdentity:
        return OAuthIdentity(
            provider="stub",
            subject="sub-1",
            email="a@b.com",
            email_verified=True,
            name="Ada",
        )


# ---------- sign_up / sign_in ----------


def test_sign_up() -> None:
    auth = make_auth()
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))


def test_sign_up_taken() -> None:
    auth = make_auth()
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))
    with pytest.raises(EmailAlreadyRegisteredError):
        sign_up(auth, _req(body=_json({"name": "B", "email": "a@b.com", "password": PASSWORD})))


def test_sign_up_bad_email() -> None:
    auth = make_auth()
    with pytest.raises(InvalidEmailError):
        sign_up(auth, _req(body=_json({"name": "Ada", "email": "no-at", "password": PASSWORD})))


def test_sign_up_weak_pw() -> None:
    auth = make_auth()
    with pytest.raises(WeakPasswordError):
        sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": "x"})))


def test_sign_up_missing_name() -> None:
    auth = make_auth()
    with pytest.raises(MissingFieldError):
        sign_up(auth, _req(body=_json({"email": "a@b.com", "password": PASSWORD})))


def test_sign_in_ok() -> None:
    auth = make_auth()
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))
    resp = sign_in(auth, _req(body=_json({"email": "a@b.com", "password": PASSWORD})))
    assert resp.status == 200


def test_sign_in_unknown() -> None:
    auth = make_auth()
    with pytest.raises(InvalidCredentialsError):
        sign_in(auth, _req(body=_json({"email": "nobody@b.com", "password": PASSWORD})))


def test_sign_in_wrong_pw() -> None:
    auth = make_auth()
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))
    with pytest.raises(InvalidCredentialsError):
        sign_in(auth, _req(body=_json({"email": "a@b.com", "password": "wrong"})))


# ---------- sign_out / get_session / list_sessions ----------


def test_sign_out() -> None:
    auth = make_auth()
    token = _signed_in(auth)
    resp = sign_out(auth, _req(cookies={"nexy_auth.session_token": token}))
    assert resp.status == 200


def test_sign_out_no_cookie() -> None:
    auth = make_auth()
    resp = sign_out(auth, _req())
    assert resp.status == 200


def test_get_session() -> None:
    auth = make_auth()
    token = _signed_in(auth)
    resp = get_session(auth, _req(cookies={"nexy_auth.session_token": token}))
    assert resp.status == 200


def test_get_session_no_cookie() -> None:
    auth = make_auth()
    with pytest.raises(InvalidSessionError):
        get_session(auth, _req())


def test_get_session_user_gone() -> None:
    auth = make_auth()
    token = _signed_in(auth)
    user = auth.users.find_by_email("a@b.com")
    auth.users.users.pop(user.id)
    with pytest.raises(UserNotFoundError):
        get_session(auth, _req(cookies={"nexy_auth.session_token": token}))


def test_list_sessions() -> None:
    auth = make_auth()
    token = _signed_in(auth)
    resp = list_sessions(auth, _req(cookies={"nexy_auth.session_token": token}))
    assert resp.status == 200


# ---------- verification / reset ----------


def test_send_verification_email() -> None:
    auth = make_auth()
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))
    resp = send_verification_email(auth, _req(body=_json({"email": "a@b.com"})))
    assert resp.status == 200


def test_send_verification_email_unknown() -> None:
    auth = make_auth()
    with pytest.raises(UserNotFoundError):
        send_verification_email(auth, _req(body=_json({"email": "nobody@b.com"})))


def test_verify_email_with_token() -> None:
    auth = make_auth()
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))
    user = auth.users.find_by_email("a@b.com")
    token_value = auth.verification._tokens.issue(user.id, VerificationPurpose.EMAIL_VERIFICATION)
    resp = verify_email(auth, _req(query={"token": token_value}))
    assert resp.status == 200


def test_verify_email_no_token() -> None:
    auth = make_auth()
    with pytest.raises(MissingFieldError):
        verify_email(auth, _req())


def test_request_password_reset() -> None:
    auth = make_auth()
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))
    resp = request_password_reset(auth, _req(body=_json({"email": "a@b.com"})))
    assert resp.status == 200


def test_request_password_reset_unknown() -> None:
    auth = make_auth()
    resp = request_password_reset(auth, _req(body=_json({"email": "nobody@b.com"})))
    assert resp.status == 200


def test_reset_password_invalid_token() -> None:
    auth = make_auth()
    with pytest.raises(InvalidTokenError):
        reset_password(auth, _req(body=_json({"token": "bad", "newPassword": PASSWORD})))


def test_reset_password_valid_token() -> None:
    auth = make_auth()
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))
    request_password_reset(auth, _req(body=_json({"email": "a@b.com"})))
    _to, token = auth.password_reset._mailer.resets[-1]
    resp = reset_password(auth, _req(body=_json({"token": token, "newPassword": "newpassword123"})))
    assert resp.status == 200


def test_change_password() -> None:
    auth = make_auth()
    token = _signed_in(auth)
    resp = change_password(
        auth,
        _req(
            cookies={"nexy_auth.session_token": token},
            body=_json({"currentPassword": PASSWORD, "newPassword": "newpassword123"}),
        ),
    )
    assert resp.status == 200


def test_change_password_no_session() -> None:
    auth = make_auth()
    with pytest.raises(InvalidSessionError):
        change_password(auth, _req(body=_json({"currentPassword": "x", "newPassword": "y"})))


def test_revoke_session() -> None:
    auth = make_auth()
    token = _signed_in(auth)
    session = auth.sessions.authenticate(token)
    resp = revoke_session(
        auth,
        _req(cookies={"nexy_auth.session_token": token}, body=_json({"sessionId": session.id})),
    )
    assert resp.status == 200


# ---------- passwordless ----------


def test_send_verification_otp() -> None:
    auth = make_auth()
    resp = send_verification_otp(auth, _req(body=_json({"email": "a@b.com"})))
    assert resp.status == 200


def test_sign_in_email_otp_valid_code() -> None:
    auth = make_auth()
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))
    send_verification_otp(auth, _req(body=_json({"email": "a@b.com"})))
    _to, code = auth.passwordless._mailer.codes[-1]
    resp = sign_in_email_otp(auth, _req(body=_json({"email": "a@b.com", "otp": code})))
    assert resp.status == 200


def test_sign_in_email_otp_unknown() -> None:
    auth = make_auth()
    with pytest.raises(InvalidCodeError):
        sign_in_email_otp(auth, _req(body=_json({"email": "a@b.com", "otp": "123456"})))


# ---------- oauth ----------


def test_sign_in_social_unknown_provider() -> None:
    auth = make_auth()
    with pytest.raises(ProviderNotFoundError):
        sign_in_social(auth, _req(body=_json({"provider": "unknown"})))


def test_sign_in_social_ok() -> None:
    auth = make_auth()
    auth.providers["stub"] = StubProvider()
    resp = sign_in_social(auth, _req(body=_json({"provider": "stub"})))
    assert resp.status == 200


def test_request_password_reset_known() -> None:
    auth = make_auth()
    sign_up(auth, _req(body=_json({"name": "Ada", "email": "a@b.com", "password": PASSWORD})))
    resp = request_password_reset(auth, _req(body=_json({"email": "a@b.com"})))
    assert resp.status == 200


def test_sign_in_social_stub() -> None:
    auth = make_auth()
    auth.providers["stub"] = StubProvider()
    resp = sign_in_social(auth, _req(body=_json({"provider": "stub"})))
    assert resp.status == 200


def test_oauth_callback_ok() -> None:
    auth = make_auth()
    auth.providers["stub"] = StubProvider()
    state_value = auth.oauth_states.issue("stub")
    resp = oauth_callback(
        auth,
        _req(
            body=b"code=abc&state=" + state_value.encode(),
            cookies={"nexy_auth.code_verifier": "verifier-1"},
        ),
        {"provider": "stub"},
    )
    assert resp.status == 200


def test_oauth_callback_unknown_provider() -> None:
    auth = make_auth()
    with pytest.raises(ProviderNotFoundError):
        oauth_callback(auth, _req(), {"provider": "unknown"})


def test_oauth_callback_missing_code() -> None:
    auth = make_auth()
    auth.providers["stub"] = StubProvider()
    state_value = auth.oauth_states.issue("stub")
    with pytest.raises(MissingFieldError):
        oauth_callback(
            auth,
            _req(
                body=b"state=" + state_value.encode(),
                cookies={"nexy_auth.code_verifier": "verifier-1"},
            ),
            {"provider": "stub"},
        )
