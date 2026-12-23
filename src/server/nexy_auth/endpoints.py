"""HTTP handlers that wire one Request to the authentication services.

The paths follow better-auth's routes. The response shapes are the JSON
contract in docs/reference/http-contract.md.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from nexy_auth.email_password import EmailPasswordService, normalize_email
from nexy_auth.errors import (
    InvalidSessionError,
    MissingFieldError,
    ProviderNotFoundError,
    UserNotFoundError,
)
from nexy_auth.http import Request, Response, json_response
from nexy_auth.models import Session, User
from nexy_auth.oauth import (
    CODE_VERIFIER_COOKIE_NAME,
    OAuthProvider,
    code_challenge,
    code_verifier,
    code_verifier_cookie,
)
from nexy_auth.oauth_sign_in import OAuthSignIn
from nexy_auth.oauth_state import OAuthStates
from nexy_auth.password_reset import PasswordResetService
from nexy_auth.passwordless import PasswordlessSignIn
from nexy_auth.ports import UserStore
from nexy_auth.session import COOKIE_NAME, IssuedSession, SessionCookie, SessionService
from nexy_auth.verification import EmailVerificationService


@dataclass(frozen=True, slots=True)
class Auth:
    """The service graph one HTTP adapter needs."""

    users: UserStore
    email_password: EmailPasswordService
    sessions: SessionService
    verification: EmailVerificationService
    password_reset: PasswordResetService
    providers: Mapping[str, OAuthProvider]
    oauth_states: OAuthStates
    oauth_sign_in: OAuthSignIn
    passwordless: PasswordlessSignIn


def sign_up(auth: Auth, request: Request) -> Response:
    """Create a user and answer with it and a session cookie."""
    payload = request.json()
    issued = auth.email_password.sign_up(
        name=required_str(payload, "name"),
        email=required_str(payload, "email"),
        password=required_str(payload, "password"),
    )
    return issued_response(auth, issued)


def sign_in(auth: Auth, request: Request) -> Response:
    """Open a session and answer with the user and a session cookie."""
    payload = request.json()
    issued = auth.email_password.sign_in(
        email=required_str(payload, "email"),
        password=required_str(payload, "password"),
        client_key=request.client_address,
    )
    return issued_response(auth, issued)


def sign_out(auth: Auth, request: Request) -> Response:
    """Revoke the session of the cookie, if any, and clear it."""
    token = request.cookie(COOKIE_NAME)
    if token is not None:
        auth.email_password.sign_out(token)
    # A clearing cookie needs no Secure flag: it carries no secret.
    cookie = SessionCookie(token=token or "", max_age_seconds=0, secure=False)
    return json_response(200, {}).with_header("Set-Cookie", cookie.clear_header())


def get_session(auth: Auth, request: Request) -> Response:
    """Answer with the user and the session of the cookie."""
    session = require_session(auth, request)
    user = require_user(auth, session.user_id)
    return json_response(200, auth_payload(user, session))


def list_sessions(auth: Auth, request: Request) -> Response:
    """Answer with the live sessions of the cookie's user."""
    session = require_session(auth, request)
    rows = auth.sessions.list_active(session.user_id)
    return json_response(200, {"sessions": [session_payload(row) for row in rows]})


def send_verification_email(auth: Auth, request: Request) -> Response:
    """Mail a verification token to the address."""
    payload = request.json()
    email = normalize_email(required_str(payload, "email"))
    user = auth.users.find_by_email(email)
    if user is None:
        raise UserNotFoundError
    auth.verification.send(user.id)
    return json_response(200, {})


def verify_email(auth: Auth, request: Request) -> Response:
    """Mark the address of the query token as verified."""
    token = request.query.get("token")
    if not token:
        raise MissingFieldError
    auth.verification.verify(token)
    return json_response(200, {"emailVerified": True})


def request_password_reset(auth: Auth, request: Request) -> Response:
    """Mail a reset token, and answer the same for an unknown address."""
    payload = request.json()
    auth.password_reset.request(required_str(payload, "email"))
    return json_response(200, {})


def reset_password(auth: Auth, request: Request) -> Response:
    """Set the new password of the reset token."""
    payload = request.json()
    auth.password_reset.reset(
        token_value=required_str(payload, "token"),
        new_password=required_str(payload, "newPassword"),
    )
    return json_response(200, {})


def change_password(auth: Auth, request: Request) -> Response:
    """Replace the password of the session's user and keep only this session."""
    session = require_session(auth, request)
    payload = request.json()
    auth.email_password.change_password(
        user_id=session.user_id,
        current_password=required_str(payload, "currentPassword"),
        new_password=required_str(payload, "newPassword"),
    )
    auth.sessions.revoke_others(session.user_id, keep=session.id)
    return json_response(200, {})


def revoke_session(auth: Auth, request: Request) -> Response:
    """Remove one session of the session's user."""
    session = require_session(auth, request)
    payload = request.json()
    auth.sessions.revoke_by_id(session.user_id, required_str(payload, "sessionId"))
    return json_response(200, {})


def send_verification_otp(auth: Auth, request: Request) -> Response:
    """Mail a passwordless sign-in code to the address."""
    payload = request.json()
    auth.passwordless.request_code(required_str(payload, "email"))
    return json_response(200, {})


def sign_in_email_otp(auth: Auth, request: Request) -> Response:
    """Sign in with the code mailed to the address."""
    payload = request.json()
    issued = auth.passwordless.verify_code(
        email=required_str(payload, "email"),
        code=required_str(payload, "otp"),
    )
    return issued_response(auth, issued)


def sign_in_social(auth: Auth, request: Request) -> Response:
    """Start a provider flow and answer with its authorization URL."""
    payload = request.json()
    provider_name = required_str(payload, "provider")
    provider = auth.providers.get(provider_name)
    if provider is None:
        raise ProviderNotFoundError
    state = auth.oauth_states.issue(provider_name)
    verifier = code_verifier()
    url = provider.authorization_url(state, code_challenge(verifier))
    cookie = code_verifier_cookie(verifier, auth.oauth_states.lifetime_seconds)
    return json_response(200, {"url": url}).with_header("Set-Cookie", cookie)


def oauth_callback(auth: Auth, request: Request, params: Mapping[str, str]) -> Response:
    """Exchange the provider code after spending the state, and sign in."""
    provider_name = params["provider"]
    provider = auth.providers.get(provider_name)
    if provider is None:
        raise ProviderNotFoundError
    code = request.value("code")
    state = request.value("state")
    verifier = request.cookie(CODE_VERIFIER_COOKIE_NAME)
    if not code or not state or not verifier:
        raise MissingFieldError
    auth.oauth_states.consume(state, provider_name)
    identity = provider.exchange_code(code, verifier)
    issued = auth.oauth_sign_in.sign_in(identity)
    response = issued_response(auth, issued)
    return response.with_header("Set-Cookie", _clear_verifier_cookie())


def _clear_verifier_cookie() -> str:
    """Expire the PKCE cookie; it is spent with the code exchange."""
    return code_verifier_cookie("", 0, secure=False)


def required_str(payload: Mapping[str, object], name: str) -> str:
    """Return a non-empty string field, or refuse the body."""
    value = payload.get(name)
    if not isinstance(value, str) or not value:
        raise MissingFieldError
    return value


def require_session(auth: Auth, request: Request) -> Session:
    """Return the live session of the cookie, or refuse it."""
    token = request.cookie(COOKIE_NAME)
    if token is None:
        raise InvalidSessionError
    return auth.sessions.authenticate(token)


def require_user(auth: Auth, user_id: str) -> User:
    """Return the user row, or refuse a dangling reference."""
    user = auth.users.find_by_id(user_id)
    if user is None:
        raise UserNotFoundError
    return user


def issued_response(auth: Auth, issued: IssuedSession) -> Response:
    """Answer with the user, the session and its Set-Cookie header."""
    user = require_user(auth, issued.session.user_id)
    response = json_response(200, auth_payload(user, issued.session))
    return response.with_header("Set-Cookie", issued.cookie.set_header())


def auth_payload(user: User, session: Session) -> dict[str, object]:
    """The JSON shape shared by sign-up, sign-in and get-session."""
    return {"user": user_payload(user), "session": session_payload(session)}


def user_payload(user: User) -> dict[str, object]:
    """The public fields of a user, in better-auth's camelCase."""
    return {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "emailVerified": user.email_verified,
        "image": user.image,
    }


def session_payload(session: Session) -> dict[str, object]:
    """The public fields of a session; the token is never one of them."""
    return {
        "id": session.id,
        "expiresAt": session.expires_at.isoformat(),
        "createdAt": session.created_at.isoformat(),
        "lastUsedAt": session.last_used_at.isoformat(),
        "ipAddress": session.ip_address,
        "userAgent": session.user_agent,
    }
