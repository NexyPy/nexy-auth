"""Dispatch an HTTP Request to the endpoint that serves it."""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping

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
from nexy_auth.errors import AuthError, NotFoundError, RequestBodyTooLargeError
from nexy_auth.http import (
    DEFAULT_MAX_BODY_BYTES,
    Request,
    Response,
    check_origin,
    error_response,
)

Handler = Callable[[Auth, Request], Response]
PatternHandler = Callable[[Auth, Request, Mapping[str, str]], Response]
PatternRoute = tuple[str, tuple[str, ...], PatternHandler]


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
        ("POST", "/sign-in/social"): sign_in_social,
        ("POST", "/email-otp/send-verification-otp"): send_verification_otp,
        ("POST", "/sign-in/email-otp"): sign_in_email_otp,
    }


def _pattern_routes() -> tuple[PatternRoute, ...]:
    """The endpoints whose path carries a name, like the provider in a callback."""
    callback = ("callback", "{provider}")
    return (
        ("GET", callback, oauth_callback),
        ("POST", callback, oauth_callback),
    )


def _segments(path: str) -> tuple[str, ...]:
    """Split a path into its non-empty segments."""
    return tuple(segment for segment in path.split("/") if segment)


def _match(pattern: tuple[str, ...], parts: tuple[str, ...]) -> dict[str, str] | None:
    """Match one pattern against path segments, capturing the named ones."""
    if len(pattern) != len(parts):
        return None
    params: dict[str, str] = {}
    for wanted, actual in zip(pattern, parts, strict=True):
        if wanted.startswith("{") and wanted.endswith("}"):
            params[wanted[1:-1]] = actual
        elif wanted != actual:
            return None
    return params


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
        self._pattern_routes = _pattern_routes()

    def handle(self, request: Request) -> Response:
        """Answer one request, turning a domain refusal into its response."""
        try:
            return self._dispatch(request)
        except AuthError as error:
            return error_response(error)

    def _dispatch(self, request: Request) -> Response:
        handler = self._routes.get((request.method, request.path))
        if handler is not None:
            check_origin(request, self._allowed_origins)
            self._check_body_size(request)
            return handler(self._auth, request)
        found = self._find_pattern(request)
        if found is not None:
            # A provider callback is a redirect back, not a browser form from
            # this app: Apple posts it cross-origin with response_mode
            # form_post. The single-use state is its CSRF defence.
            self._check_body_size(request)
            pattern_handler, params = found
            return pattern_handler(self._auth, request, params)
        raise NotFoundError

    def _check_body_size(self, request: Request) -> None:
        if len(request.body) > self._max_body:
            raise RequestBodyTooLargeError

    def _find_pattern(self, request: Request) -> tuple[PatternHandler, dict[str, str]] | None:
        for method, pattern, handler in self._pattern_routes:
            if method != request.method:
                continue
            params = _match(pattern, _segments(request.path))
            if params is not None:
                return handler, params
        return None
