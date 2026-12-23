"""The Google adapter verifies the ID token signature and claims with a fake transport."""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlparse

import pytest
from nexy_auth.errors import ProviderExchangeError
from nexy_auth.google import DISCOVERY_URL, GoogleProvider

from fakes import FakeClock, b64url_encode, rsa_jwk, sign_id_token

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
EXPIRES = int(NOW.timestamp()) + 600

DISCOVERY = {
    "issuer": "https://accounts.google.com",
    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
    "token_endpoint": "https://oauth2.googleapis.com/token",
    "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
}
CLAIMS = {
    "iss": "https://accounts.google.com",
    "aud": "client-1",
    "sub": "google-123",
    "email": "ada@example.com",
    "email_verified": True,
    "name": "Ada Lovelace",
    "iat": int(NOW.timestamp()) - 60,
    "exp": EXPIRES,
}


JWKS = {
    "keys": [
        "junk-entry",
        {"kty": "EC", "kid": "ec-key", "crv": "P-256"},
        rsa_jwk(),
    ]
}


def make_token(claims: Mapping[str, object] | None = None, kid: str = "test-key") -> str:
    return sign_id_token({**CLAIMS, **(claims or {})}, kid)


class FakeTransport:
    """A transport that routes discovery, token and JWKS calls to canned data."""

    def __init__(
        self,
        discovery: object,
        token_payload: Mapping[str, object],
        jwks: object,
    ) -> None:
        self._discovery = discovery
        self._token_payload = token_payload
        self._jwks = jwks
        self.posts: list[tuple[str, Mapping[str, str], Mapping[str, str]]] = []
        self.gets: list[str] = []

    def post_form(
        self, url: str, fields: Mapping[str, str], headers: Mapping[str, str]
    ) -> Mapping[str, object]:
        self.posts.append((url, fields, headers))
        return self._token_payload

    def get_json(self, url: str, _headers: Mapping[str, str]) -> object:
        self.gets.append(url)
        if url == DISCOVERY_URL:
            return self._discovery
        return self._jwks


def make_provider(
    token: str | None = None,
    token_payload: Mapping[str, object] | None = None,
    claims: Mapping[str, object] | None = None,
    discovery: object = DISCOVERY,
    jwks: object = JWKS,
    redirect_uri: str | None = None,
) -> tuple[GoogleProvider, FakeTransport]:
    payload = token_payload
    if payload is None:
        payload = {"id_token": token if token is not None else make_token(claims)}
    transport = FakeTransport(discovery=discovery, token_payload=payload, jwks=jwks)
    provider = GoogleProvider(
        client_id="client-1",
        client_secret="secret-1",
        transport=transport,
        clock=FakeClock(NOW),
        redirect_uri=redirect_uri,
    )
    return provider, transport


def test_authorization_url_uses_discovery_and_pkce_and_caches_it() -> None:
    provider, transport = make_provider(redirect_uri="https://app.example.com/callback/google")

    first = provider.authorization_url("state-1", "challenge-1")
    query = parse_qs(urlparse(provider.authorization_url("state-1", "challenge-1")).query)

    assert urlparse(first).path == "/o/oauth2/v2/auth"
    assert query["client_id"] == ["client-1"]
    assert query["response_type"] == ["code"]
    assert query["scope"] == ["openid email profile"]
    assert query["state"] == ["state-1"]
    assert query["code_challenge"] == ["challenge-1"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == ["https://app.example.com/callback/google"]
    assert transport.gets.count(DISCOVERY_URL) == 1


def test_authorization_url_omits_the_redirect_uri_by_default() -> None:
    provider, _ = make_provider()

    query = parse_qs(urlparse(provider.authorization_url("state-1", "challenge-1")).query)

    assert "redirect_uri" not in query


def test_authorization_url_refuses_a_discovery_that_is_not_an_object() -> None:
    provider, _ = make_provider(discovery="junk")

    with pytest.raises(ProviderExchangeError):
        provider.authorization_url("state-1", "challenge-1")


def test_exchange_code_returns_the_id_token_claims() -> None:
    provider, transport = make_provider()

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.provider == "google"
    assert identity.subject == "google-123"
    assert identity.email == "ada@example.com"
    assert identity.email_verified is True
    assert identity.name == "Ada Lovelace"
    url, fields, _ = transport.posts[0]
    assert url == "https://oauth2.googleapis.com/token"
    assert fields == {
        "client_id": "client-1",
        "client_secret": "secret-1",
        "code": "code-1",
        "code_verifier": "verifier-1",
        "grant_type": "authorization_code",
    }
    assert "https://www.googleapis.com/oauth2/v3/certs" in transport.gets


def test_exchange_code_accepts_an_audience_list() -> None:
    provider, _ = make_provider(claims={"aud": ["other-app", "client-1"]})

    assert provider.exchange_code("code-1", "verifier-1").subject == "google-123"


@pytest.mark.parametrize("aud", ["other-app", ["other-app", "another-app"], 123])
def test_exchange_code_refuses_a_wrong_audience(aud: object) -> None:
    provider, _ = make_provider(claims={"aud": aud})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_a_wrong_issuer() -> None:
    provider, _ = make_provider(claims={"iss": "https://evil.example.com"})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_an_expired_id_token() -> None:
    provider, _ = make_provider(claims={"exp": int(NOW.timestamp()) - 1})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_a_tampered_payload() -> None:
    header, _, signature = make_token().split(".")
    forged = b64url_encode(json.dumps({**CLAIMS, "email": "eve@evil.example"}).encode())
    provider, _ = make_provider(token=f"{header}.{forged}.{signature}")

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_an_unknown_kid() -> None:
    provider, _ = make_provider(token=make_token(kid="other-key"))

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_a_truncated_signature() -> None:
    header, payload, signature = make_token().split(".")
    provider, _ = make_provider(token=f"{header}.{payload}.{signature[:16]}")

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


@pytest.mark.parametrize(
    "jwks",
    [
        {"keys": [{"kty": "RSA", "kid": "test-key"}]},
        {"keys": [{"kty": "RSA", "kid": "test-key", "n": "a", "e": "AQAB"}]},
        {"keys": "not-a-list"},
        "not-a-document",
    ],
)
def test_exchange_code_refuses_an_unusable_jwks_document(jwks: object) -> None:
    provider, _ = make_provider(jwks=jwks)

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_sends_the_redirect_uri_when_configured() -> None:
    provider, transport = make_provider(redirect_uri="https://app.example.com/callback/google")

    provider.exchange_code("code-1", "verifier-1")

    assert transport.posts[0][1]["redirect_uri"] == "https://app.example.com/callback/google"


@pytest.mark.parametrize(
    "token_payload", [{"access_token": "ya29.test"}, {"error": "invalid_grant"}]
)
def test_exchange_code_refuses_a_token_answer_without_an_id_token(
    token_payload: Mapping[str, object],
) -> None:
    provider, _ = make_provider(token_payload=token_payload)

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


@pytest.mark.parametrize(
    "token",
    [
        "one.two",
        "a.b.c",
        b64url_encode(b"[1]") + "." + b64url_encode(b"{}") + ".sig",
        b64url_encode(b'{"kid":"test-key"}') + "." + b64url_encode(b"[1]") + ".sig",
    ],
)
def test_exchange_code_refuses_a_malformed_id_token(token: str) -> None:
    provider, _ = make_provider(token=token)

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


@pytest.mark.parametrize(
    "claims",
    [
        {"email": None},
        {"sub": ""},
        {"exp": "soon"},
    ],
)
def test_exchange_code_refuses_incomplete_claims(claims: Mapping[str, object]) -> None:
    provider, _ = make_provider(claims=claims)

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_keeps_an_unverified_email_unverified() -> None:
    provider, _ = make_provider(claims={"email_verified": False})

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.email == "ada@example.com"
    assert identity.email_verified is False


def test_exchange_code_refuses_a_discovery_without_a_token_endpoint() -> None:
    discovery = {key: value for key, value in DISCOVERY.items() if key != "token_endpoint"}
    provider, transport = make_provider(discovery=discovery)

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")

    assert transport.posts == []
