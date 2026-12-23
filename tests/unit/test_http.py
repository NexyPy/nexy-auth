"""HTTP primitives bound the body, check the origin and map errors to statuses."""

import json
from collections.abc import Iterator

import pytest
from nexy_auth.errors import (
    AuthError,
    InvalidCredentialsError,
    InvalidOriginError,
    MalformedBodyError,
    MissingOriginError,
    RateLimitedError,
    RequestBodyTooLargeError,
)
from nexy_auth.http import (
    Request,
    Response,
    check_origin,
    error_response,
    json_response,
    parse_cookies,
    read_body,
)

ALLOWED_ORIGIN = "https://app.example.com"
ALLOWED = {ALLOWED_ORIGIN}


ALLOWED_ORIGIN = "https://app.example.com"
ALLOWED = {ALLOWED_ORIGIN}


def test_request_normalizes_the_method_and_header_names() -> None:
    request = Request(method="post", path="/sign-in", headers={"Origin": ALLOWED_ORIGIN})

    assert request.method == "POST"
    assert request.header("ORIGIN") == ALLOWED_ORIGIN
    assert request.header("missing") is None


def test_request_reads_the_session_cookie() -> None:
    request = Request(
        method="GET", path="/", headers={"Cookie": "a=1; nexy_auth.session_token=token-1"}
    )

    assert request.cookie("nexy_auth.session_token") == "token-1"
    assert request.cookie("absent") is None


def test_request_without_a_cookie_header_has_no_cookie() -> None:
    assert Request(method="GET", path="/", headers={}).cookie("a") is None


def test_parse_cookies_ignores_malformed_pairs_and_keeps_the_first_duplicate() -> None:
    cookies = parse_cookies("good=1; junk; =empty; good=2; spaced = 3 ")

    assert cookies == {"good": "1", "spaced": "3"}


def test_request_parses_a_json_object() -> None:
    request = Request(
        method="POST", path="/sign-in", headers={}, body=b'{"email": "ada@example.com"}'
    )

    assert request.json() == {"email": "ada@example.com"}


@pytest.mark.parametrize("body", [b"not json", b"[]", b'{"a": "\xff"}'])
def test_request_refuses_a_body_that_is_not_a_json_object(body: bytes) -> None:
    request = Request(method="POST", path="/sign-in", headers={}, body=body)

    with pytest.raises(MalformedBodyError):
        request.json()


def test_read_body_joins_a_stream() -> None:
    assert read_body([b"ab", b"cd"]) == b"abcd"


def test_read_body_accepts_exactly_the_limit() -> None:
    assert read_body([b"abc", b"de"], limit=5) == b"abcde"


def test_read_body_refuses_one_byte_over_the_limit() -> None:
    with pytest.raises(RequestBodyTooLargeError):
        read_body([b"abc", b"def"], limit=5)


def test_read_body_stops_at_the_refused_chunk() -> None:
    read: list[bytes] = []

    def chunks() -> Iterator[bytes]:
        for chunk in (b"abc", b"def", b"never"):
            read.append(chunk)
            yield chunk

    with pytest.raises(RequestBodyTooLargeError):
        read_body(chunks(), limit=5)

    assert read == [b"abc", b"def"]


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_check_origin_ignores_a_safe_method(method: str) -> None:
    check_origin(Request(method=method, path="/", headers={}), ALLOWED)


def test_check_origin_accepts_an_allowed_origin() -> None:
    check_origin(Request(method="POST", path="/", headers={"Origin": ALLOWED_ORIGIN}), ALLOWED)


@pytest.mark.parametrize("origin", [None, "null"])
def test_check_origin_refuses_a_missing_or_null_origin(origin: str | None) -> None:
    headers = {} if origin is None else {"Origin": origin}

    with pytest.raises(MissingOriginError):
        check_origin(Request(method="POST", path="/", headers=headers), ALLOWED)


def test_check_origin_refuses_another_origin() -> None:
    request = Request(method="POST", path="/", headers={"Origin": "https://evil.example"})

    with pytest.raises(InvalidOriginError):
        check_origin(request, ALLOWED)


def test_json_response_sets_the_content_type() -> None:
    response = json_response(200, {"ok": True})

    assert response.status == 200
    assert response.header("content-type") == "application/json"
    assert response.body == b'{"ok":true}'


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (InvalidCredentialsError(), 401),
        (RateLimitedError(), 429),
        (InvalidOriginError(), 403),
        (RequestBodyTooLargeError(), 413),
    ],
)
def test_error_response_maps_the_status_and_the_code(error: AuthError, status: int) -> None:
    response = error_response(error)

    assert response.status == status
    assert json.loads(response.body) == {"code": error.code, "message": error.code}


def test_every_error_has_an_http_status() -> None:
    for error_class in all_subclasses(AuthError):
        assert 400 <= error_class.status < 600, error_class.__name__


def all_subclasses(parent: type) -> list[type]:
    found: list[type] = []
    for child in parent.__subclasses__():
        found.append(child)
        found.extend(all_subclasses(child))
    return found


def test_response_with_header_appends_without_mutating() -> None:
    base = Response(status=200)

    with_header = base.with_header("Set-Cookie", "a=b")

    assert base.headers == ()
    assert with_header.header("set-cookie") == "a=b"


def test_form_parses_urlencoded_pairs_and_keeps_the_first_duplicate() -> None:
    request = Request(
        method="POST", path="/callback/apple", headers={}, body=b"code=abc&code=second&state=x%20y"
    )

    assert request.form() == {"code": "abc", "state": "x y"}


def test_form_refuses_a_body_that_is_not_utf8() -> None:
    request = Request(method="POST", path="/callback/apple", headers={}, body=b"code=\xff")

    with pytest.raises(MalformedBodyError):
        request.form()


def test_value_prefers_the_query_then_the_form_then_none() -> None:
    from_query = Request(
        method="POST", path="/", headers={}, query={"code": "query"}, body=b"code=form"
    )
    from_form = Request(method="POST", path="/", headers={}, body=b"code=form")

    assert from_query.value("code") == "query"
    assert from_form.value("code") == "form"
    assert from_form.value("absent") is None
