"""Starlette handlers and middlewares for nexy-auth.

These handlers adapt Starlette requests and responses to the framework-agnostic
``Request``/``Response`` in ``nexy_auth.http``. They can be registered on any
Starlette or FastAPI router -- file-based (FBR) or modular -- without
nexy-auth creating a router of its own.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from starlette.authentication import (
    AuthCredentials,
    AuthenticationBackend,
    BaseUser,
)
from starlette.requests import HTTPConnection
from starlette.requests import Request as StarletteRequest
from starlette.responses import Response as StarletteResponse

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
from nexy_auth.errors import InvalidSessionError
from nexy_auth.http import Request as AuthRequest
from nexy_auth.http import Response as AuthResponse
from nexy_auth.models import User
from nexy_auth.session import COOKIE_NAME


def _to_auth_request(request: StarletteRequest, body: bytes) -> AuthRequest:
    """Adapt a Starlette request to the framework-agnostic auth request."""
    return AuthRequest(
        method=request.method,
        path=request.url.path,
        headers=dict(request.headers.items()),
        body=body,
        query=dict(request.query_params.items()),
        client_address=request.client.host if request.client else None,
    )


def _to_starlette_response(response: AuthResponse) -> StarletteResponse:
    """Adapt an auth response to a Starlette response."""
    return StarletteResponse(
        content=response.body,
        status_code=response.status,
        headers=dict(response.headers),
    )


def _make_handler(
    auth: Auth,
    endpoint: Callable[[Auth, AuthRequest], AuthResponse],
) -> Callable[[StarletteRequest], Awaitable[StarletteResponse]]:
    """Wrap one sync endpoint as an async Starlette route handler."""

    async def handler(request: StarletteRequest) -> StarletteResponse:
        body = await request.body()
        auth_request = _to_auth_request(request, body)
        auth_response = endpoint(auth, auth_request)
        return _to_starlette_response(auth_response)

    return handler


def make_oauth_callback(
    auth: Auth,
) -> Callable[[StarletteRequest, str], Awaitable[StarletteResponse]]:
    """Wrap the provider callback as an async Starlette route handler.

    The ``provider`` path parameter is passed separately because Starlette
    injects path parameters as keyword arguments.
    """

    async def handler(request: StarletteRequest, provider: str) -> StarletteResponse:
        body = await request.body()
        auth_request = _to_auth_request(request, body)
        auth_response = oauth_callback(auth, auth_request, {"provider": provider})
        return _to_starlette_response(auth_response)

    return handler


_ENDPOINT_HANDLERS = [
    ("sign_up", sign_up),
    ("sign_in", sign_in),
    ("sign_out", sign_out),
    ("get_session", get_session),
    ("list_sessions", list_sessions),
    ("send_verification_email", send_verification_email),
    ("verify_email", verify_email),
    ("request_password_reset", request_password_reset),
    ("reset_password", reset_password),
    ("change_password", change_password),
    ("revoke_session", revoke_session),
    ("send_verification_otp", send_verification_otp),
    ("sign_in_email_otp", sign_in_email_otp),
    ("sign_in_social", sign_in_social),
]


def make_handlers(
    auth: Auth,
) -> dict[str, Callable[[StarletteRequest], Awaitable[StarletteResponse]]]:
    """Create Starlette handlers for every auth endpoint.

    Returns a dict keyed by endpoint name. The HTTP method for each endpoint:

    - ``sign_up`` POST, ``sign_in`` POST, ``sign_out`` POST,
    - ``get_session`` GET, ``list_sessions`` GET,
    - ``send_verification_email`` POST, ``verify_email`` GET,
    - ``request_password_reset`` POST, ``reset_password`` POST,
    - ``change_password`` POST, ``revoke_session`` POST,
    - ``send_verification_otp`` POST, ``sign_in_email_otp`` POST,
    - ``sign_in_social`` POST, plus ``oauth_callback`` GET/POST with a
      ``{provider}`` path parameter (see :func:`make_oauth_callback`).
    """
    return {name: _make_handler(auth, endpoint) for name, endpoint in _ENDPOINT_HANDLERS}


class AuthUser(BaseUser):
    """A Starlette user backed by a nexy-auth user row."""

    def __init__(self, user: User) -> None:
        self._user = user

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def identity(self) -> str:
        return self._user.id

    @property
    def display_name(self) -> str:
        return self._user.name or ""


class AuthBackend(AuthenticationBackend):
    """Starlette authentication backend backed by nexy-auth sessions.

    Reads the session cookie, authenticates it through the injected
    :class:`~nexy_auth.session.SessionService`, and resolves the user through
    the injected :class:`~nexy_auth.ports.UserStore`.
    """

    def __init__(self, auth: Auth) -> None:
        self._auth = auth

    async def authenticate(
        self, request: HTTPConnection[Any]
    ) -> tuple[AuthCredentials, BaseUser] | None:
        """Return the authenticated user, or None when there is no session."""
        token = request.cookies.get(COOKIE_NAME)
        if token is None:
            return None
        try:
            session = self._auth.sessions.authenticate(token)
        except InvalidSessionError:
            return None
        user = self._auth.users.find_by_id(session.user_id)
        if user is None:
            return None
        return AuthCredentials(["authenticated"]), AuthUser(user)


def session_config(secret_key: str, **kwargs: Any) -> dict[str, Any]:
    """Build ``SessionMiddleware`` options for ``useSession`` in nexyconfig.py.

    Returns a dict ready to be spread into the config value:

    .. code-block:: python

        useSession = nexy_auth.session_config("secret-key-123", same_site="lax")
    """
    options = {"secret_key": secret_key}
    options.update(kwargs)
    return options
