"""Dispatch an HTTP Request to the endpoint that serves it."""

from __future__ import annotations

from collections.abc import Callable, Collection

from nexy_auth.endpoints import (
    Auth,
    change_password,
    get_session,
    list_sessions,
    request_password_reset,
    reset_password,
    revoke_session,
    send_verification_email,
    sign_in,
    sign_out,
    sign_up,
    verify_email,
)
from nexy_auth.errors import AuthError, NotFoundError, RequestBodyTooLargeError
from nexy_auth.http import (
    DEFAULT_MAX_BODY_BYTES,
    Request,
    Response,
    check_origin,
    error_response,
)

Handler = Callable[[Auth, Request], Response]


def _routes() -> dict[tuple[str, str], Handler]:
    """The method and path of every endpoint, on better-auth's names."""
    return {
        ("POST", "/sign-up/email"): sign_up,
        ("POST", "/sign-in/email"): sign_in,
        ("POST", "/sign-out"): sign_out,
        ("GET", "/get-session"): get_session,
        ("GET", "/list-sessions"): list_sessions,
        ("POST", "/send-verification-email"): send_verification_email,
        ("GET", "/verify-email"): verify_email,
        ("POST", "/request-password-reset"): request_password_reset,
        ("POST", "/reset-password"): reset_password,
        ("POST", "/change-password"): change_password,
        ("POST", "/revoke-session"): revoke_session,
    }


class Router:
    """Serve the authentication endpoints for one service graph."""

    def __init__(
        self,
        auth: Auth,
        allowed_origins: Collection[str],
        max_body: int = DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        self._auth = auth
        self._allowed_origins = allowed_origins
        self._max_body = max_body
        self._routes = _routes()

    def handle(self, request: Request) -> Response:
        """Answer one request, turning a domain refusal into its response."""
        try:
            return self._dispatch(request)
        except AuthError as error:
            return error_response(error)

    def _dispatch(self, request: Request) -> Response:
        check_origin(request, self._allowed_origins)
        if len(request.body) > self._max_body:
            raise RequestBodyTooLargeError
        handler = self._routes.get((request.method, request.path))
        if handler is None:
            raise NotFoundError
        return handler(self._auth, request)
