"""The Apple adapter signs its client secret and verifies Apple's ID token."""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlparse

import pytest
from nexy_auth.apple import AUTHORIZE_URL, EXCHANGE_URL, JWKS_URL, AppleProvider
from nexy_auth.errors import ProviderExchangeError
from nexy_auth.rs256 import b64url_decode

from fakes import TEST_EC384_PEM, TEST_EC_PEM, FakeClock, rsa_jwk, sign_id_token

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
CLAIMS: dict[str, object] = {
    "iss": "https://appleid.apple.com",
    "aud": "client-1",
    "sub": "apple-123",
    "email": "ada@privaterelay.appleid.example",
    "email_verified": "true",
    "exp": int(NOW.timestamp()) + 600,
}
JWKS = {"keys": [rsa_jwk()]}


class FakeTransport:
    """A transport that records the token call and answers the JWKS document."""

    def __init__(self, token_payload: Mapping[str, object]) -> None:
        self._token_payload = token_payload
        self.posts: list[tuple[str, Mapping[str, str], Mapping[str, str]]] = []
        self.gets: list[str] = []

    def post_form(
        self, url: str, fields: Mapping[str, str], headers: Mapping[str, str]
    ) -> Mapping[str, object]:
        self.posts.append((url, fields, headers))
        return self._token_payload

    def get_json(self, url: str, _headers: Mapping[str, str]) -> object:
        self.gets.append(url)
        return JWKS


def make_provider(
    claims: Mapping[str, object] | None = None,
    token_payload: Mapping[str, object] | None = None,
    redirect_uri: str | None = "https://app.example.com/callback/apple",
    private_key_pem: str = TEST_EC_PEM,
) -> tuple[AppleProvider, FakeTransport]:
    token = sign_id_token({**CLAIMS, **(claims or {})})
    payload = token_payload if token_payload is not None else {"id_token": token}
    transport = FakeTransport(payload)
    provider = AppleProvider(
        client_id="client-1",
        team_id="TEAMID1234",
        key_id="KEYID12345",
        private_key_pem=private_key_pem,
        transport=transport,
        clock=FakeClock(NOW),
        redirect_uri=redirect_uri,
    )
    return provider, transport


def decode_segment(segment: str) -> dict[str, object]:
    value = json.loads(b64url_decode(segment))
    assert isinstance(value, dict)
    return value


def test_authorization_url_uses_form_post_and_pkce() -> None:
    provider, _ = make_provider()

    url = provider.authorization_url("state-1", "challenge-1")
    query = parse_qs(urlparse(url).query)

    assert url.startswith(f"{AUTHORIZE_URL}?")
    assert query["client_id"] == ["client-1"]
    assert query["response_type"] == ["code id_token"]
    assert query["response_mode"] == ["form_post"]
    assert query["scope"] == ["email name"]
    assert query["state"] == ["state-1"]
    assert query["code_challenge"] == ["challenge-1"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == ["https://app.example.com/callback/apple"]


def test_authorization_url_omits_the_redirect_uri_by_default() -> None:
    provider, _ = make_provider(redirect_uri=None)

    query = parse_qs(urlparse(provider.authorization_url("state-1", "challenge-1")).query)

    assert "redirect_uri" not in query


def test_exchange_code_sends_a_signed_es256_client_secret() -> None:
    provider, transport = make_provider()

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.provider == "apple"
    assert identity.subject == "apple-123"
    assert identity.email == "ada@privaterelay.appleid.example"
    assert identity.email_verified is True
    assert identity.name is None
    url, fields, headers = transport.posts[0]
    assert url == EXCHANGE_URL
    assert fields["client_id"] == "client-1"
    assert fields["code"] == "code-1"
    assert fields["code_verifier"] == "verifier-1"
    assert fields["grant_type"] == "authorization_code"
    assert fields["redirect_uri"] == "https://app.example.com/callback/apple"
    assert headers == {"Accept": "application/json"}
    assert transport.gets == [JWKS_URL]
    header_segment, payload_segment, signature_segment = fields["client_secret"].split(".")
    assert decode_segment(header_segment) == {"alg": "ES256", "kid": "KEYID12345", "typ": "JWT"}
    payload = decode_segment(payload_segment)
    assert payload["iss"] == "TEAMID1234"
    assert payload["aud"] == "https://appleid.apple.com"
    assert payload["sub"] == "client-1"
    assert payload["iat"] == int(NOW.timestamp())
    assert payload["exp"] - payload["iat"] == 180 * 24 * 60 * 60
    assert len(b64url_decode(signature_segment)) == 64


def test_exchange_code_omits_the_redirect_uri_by_default() -> None:
    provider, transport = make_provider(redirect_uri=None)

    provider.exchange_code("code-1", "verifier-1")

    assert "redirect_uri" not in transport.posts[0][1]


@pytest.mark.parametrize("verified", [True, "true"])
def test_exchange_code_accepts_boolean_and_string_verified(verified: object) -> None:
    provider, _ = make_provider(claims={"email_verified": verified})

    assert provider.exchange_code("code-1", "verifier-1").email_verified is True


@pytest.mark.parametrize("verified", [False, "false", None])
def test_exchange_code_treats_other_verified_values_as_unverified(
    verified: object,
) -> None:
    provider, _ = make_provider(claims={"email_verified": verified})

    assert provider.exchange_code("code-1", "verifier-1").email_verified is False


def test_exchange_code_refuses_a_wrong_issuer() -> None:
    provider, _ = make_provider(claims={"iss": "https://evil.example.com"})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


@pytest.mark.parametrize("claims", [{"sub": ""}, {"email": None}])
def test_exchange_code_refuses_incomplete_claims(claims: Mapping[str, object]) -> None:
    provider, _ = make_provider(claims=claims)

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


@pytest.mark.parametrize("token_payload", [{"access_token": "at"}, {"error": "invalid_grant"}])
def test_exchange_code_refuses_a_token_answer_without_an_id_token(
    token_payload: Mapping[str, object],
) -> None:
    provider, _ = make_provider(token_payload=token_payload)

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


@pytest.mark.parametrize("pem", [TEST_EC384_PEM, "not a pem"])
def test_a_non_p256_private_key_is_refused(pem: str) -> None:
    with pytest.raises(ValueError):
        make_provider(private_key_pem=pem)
