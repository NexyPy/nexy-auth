"""The Google adapter verifies the ID token signature and claims with a fake transport."""

import base64
import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlparse

import pytest
from nexy_auth.errors import ProviderExchangeError
from nexy_auth.google import DISCOVERY_URL, GoogleProvider

from fakes import FakeClock

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
EXPIRES = int(NOW.timestamp()) + 600

# A throwaway 2048-bit RSA key that exists only to sign test tokens.
TEST_N = int(
    "2206958307718184081707634799342947450392366822026927996023042418104098203757"
    "2219227266923228642156436327451035147979726085529643942392150117611440938669"
    "0466784994390713517295917723870708175597350953591991062704069513944242350191"
    "0264010378414683543571867840309127961305451610479545250077833854372087285220"
    "3493729843320634517545566842437755241128956555526114168144200876893318497258"
    "6888518716391836369850704355684265854566156954222461125381529601448238937792"
    "8836990820382655300092922205068094784366267659387097411916887301210428218031"
    "7131672384342676649821961521548051844770876118902236768622197556932539606035"
    "163213433"
)
TEST_E = 65537
TEST_D = int(
    "5319386784304036696930623342405211355915044083867565094096309534610504181012"
    "2551836171191243181510231981552163504016776504653499263776492865910817389787"
    "5900018686794376977521955589314841085002312434300851248033806561124515651342"
    "7530688609492797187107605989362201894925193402511179433990262450543217385471"
    "0992736785089685380816122127562317995525372474287790857501278036935136932991"
    "4418293257089507064442121706406886723196292876341970462416097801256678658431"
    "5560265551830688924462793069643295371058317599058094245711713161249855973369"
    "1433632436408419454809746318041131920076491608728837924614774001723054121358"
    "77146773"
)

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


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


JWKS = {
    "keys": [
        "junk-entry",
        {"kty": "EC", "kid": "ec-key", "crv": "P-256"},
        {
            "kty": "RSA",
            "kid": "test-key",
            "n": _b64url(TEST_N.to_bytes(256, "big")),
            "e": _b64url(TEST_E.to_bytes(3, "big")),
        },
    ]
}


def _sign(signing_input: bytes) -> str:
    suffix = bytes.fromhex("3031300d060960864801650304020105000420")
    suffix += hashlib.sha256(signing_input).digest()
    encoded = b"\x00\x01" + b"\xff" * (256 - len(suffix) - 3) + b"\x00" + suffix
    signature = pow(int.from_bytes(encoded, "big"), TEST_D, TEST_N).to_bytes(256, "big")
    return _b64url(signature)


def make_token(claims: Mapping[str, object] | None = None, kid: str = "test-key") -> str:
    merged = {**CLAIMS, **(claims or {})}
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode())
    payload = _b64url(json.dumps(merged).encode())
    return f"{header}.{payload}.{_sign(f'{header}.{payload}'.encode())}"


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
    forged = _b64url(json.dumps({**CLAIMS, "email": "eve@evil.example"}).encode())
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
        _b64url(b"[1]") + "." + _b64url(b"{}") + ".sig",
        _b64url(b'{"kid":"test-key"}') + "." + _b64url(b"[1]") + ".sig",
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
