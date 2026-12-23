"""Transport primitives shared by every HTTP adapter.

An adapter turns its framework request into Request, calls the services and
serializes Response. Nothing here imports a framework or a server.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from urllib.parse import parse_qs

from nexy_auth.errors import (
    AuthError,
    InvalidOriginError,
    MalformedBodyError,
    MissingOriginError,
    RequestBodyTooLargeError,
)

DEFAULT_MAX_BODY_BYTES = 1_048_576
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
JSON_CONTENT_TYPE = "application/json"


@dataclass(frozen=True, slots=True)
class Request:
    """A framework request reduced to what the services need."""

    method: str
    path: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""
    query: Mapping[str, str] = field(default_factory=dict)
    client_address: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "method", self.method.upper())
        object.__setattr__(
            self,
            "headers",
            {name.lower(): value for name, value in self.headers.items()},
        )

    def header(self, name: str) -> str | None:
        """Return one header, ignoring its case."""
        return self.headers.get(name.lower())

    def cookie(self, name: str) -> str | None:
        """Return one cookie value, or None."""
        return parse_cookies(self.header("cookie") or "").get(name)

    def json(self) -> dict[str, object]:
        """Parse the body as a JSON object, or refuse it."""
        try:
            payload = json.loads(self.body)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
            raise MalformedBodyError from None
        if not isinstance(payload, dict):
            raise MalformedBodyError
        return payload

    def form(self) -> dict[str, str]:
        """Parse the body as form fields, keeping the first value of each."""
        try:
            text = self.body.decode("utf-8")
        except UnicodeDecodeError:
            raise MalformedBodyError from None
        return {name: values[0] for name, values in parse_qs(text, keep_blank_values=True).items()}

    def value(self, name: str) -> str | None:
        """Return a query value, falling back to the form body (Apple's form_post)."""
        return self.query.get(name) or self.form().get(name)


def parse_cookies(header: str) -> dict[str, str]:
    """Read the first value of each cookie; malformed pairs are ignored."""
    cookies: dict[str, str] = {}
    for pair in header.split(";"):
        name, separator, value = pair.strip().partition("=")
        name, value = name.strip(), value.strip()
        if not separator or not name or name in cookies:
            continue
        cookies[name] = value
    return cookies


def read_body(chunks: Iterable[bytes], limit: int = DEFAULT_MAX_BODY_BYTES) -> bytes:
    """Join a stream while staying under the limit; refuse the first byte over."""
    received = bytearray()
    for chunk in chunks:
        if len(received) + len(chunk) > limit:
            raise RequestBodyTooLargeError
        received.extend(chunk)
    return bytes(received)


def check_origin(request: Request, allowed_origins: Collection[str]) -> None:
    """Refuse a state-changing request that comes from another origin.

    A browser sends Origin on every cross-site POST, and the SameSite=Lax
    cookie is a second barrier. A missing or null Origin is refused, like
    better-auth. Origins match exactly, so configure them without a path.
    """
    if request.method in SAFE_METHODS:
        return
    origin = request.header("origin")
    if origin is None or origin == "null":
        raise MissingOriginError
    if origin not in allowed_origins:
        raise InvalidOriginError


@dataclass(frozen=True, slots=True)
class Response:
    """A framework response reduced to status, headers and body."""

    status: int
    body: bytes = b""
    headers: tuple[tuple[str, str], ...] = ()

    def header(self, name: str) -> str | None:
        """Return one header, ignoring its case."""
        wanted = name.lower()
        return next((value for key, value in self.headers if key.lower() == wanted), None)

    def with_header(self, name: str, value: str) -> Response:
        """Return a copy with one more header, keeping this response."""
        return replace(self, headers=(*self.headers, (name, value)))


def json_response(status: int, payload: Mapping[str, object]) -> Response:
    """Build a JSON response with a compact body."""
    body = json.dumps(payload, separators=(",", ":")).encode("ascii")
    return Response(status=status, body=body, headers=(("Content-Type", JSON_CONTENT_TYPE),))


def error_response(error: AuthError) -> Response:
    """Map a domain refusal to its HTTP status and JSON body."""
    return json_response(error.status, {"code": error.code, "message": str(error)})
