"""The Microsoft adapter binds the issuer to the tenant and reads the oid claim."""

from collections.abc import Mapping
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlparse

import pytest
from nexy_auth.errors import ProviderExchangeError
from nexy_auth.microsoft import CONSUMER_TENANT_ID, MicrosoftProvider

from fakes import FakeClock, rsa_jwk, sign_id_token

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
TENANT_ID = "72f988bf-86f1-41af-91ab-2d7cd011db47"
ISSUER = f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"
CLAIMS: dict[str, object] = {
    "iss": ISSUER,
    "aud": "client-1",
    "sub": "subject-ignored",
    "oid": "oid-123",
    "tid": TENANT_ID,
    "email": "ada@example.com",
    "name": "Ada Lovelace",
    "verified_primary_email": ["ada@example.com"],
    "exp": int(NOW.timestamp()) + 600,
}
JWKS = {"keys": ["junk-entry", rsa_jwk()]}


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
    tenant: str = "common",
    authority: str = "https://login.microsoftonline.com",
    redirect_uri: str | None = None,
    token_payload: Mapping[str, object] | None = None,
) -> tuple[MicrosoftProvider, FakeTransport]:
    token = sign_id_token({**CLAIMS, **(claims or {})})
    payload = token_payload if token_payload is not None else {"id_token": token}
    transport = FakeTransport(payload)
    provider = MicrosoftProvider(
        client_id="client-1",
        client_secret="secret-1",
        transport=transport,
        clock=FakeClock(NOW),
        tenant=tenant,
        authority=authority,
        redirect_uri=redirect_uri,
    )
    return provider, transport


def test_authorization_url_uses_the_tenant_endpoint_and_default_scopes() -> None:
    provider, _ = make_provider(redirect_uri="https://app.example.com/callback/microsoft")

    url = provider.authorization_url("state-1", "challenge-1")
    query = parse_qs(urlparse(url).query)

    assert urlparse(url).path == "/common/oauth2/v2.0/authorize"
    assert query["client_id"] == ["client-1"]
    assert query["response_type"] == ["code"]
    assert query["scope"] == ["openid profile email User.Read offline_access"]
    assert query["state"] == ["state-1"]
    assert query["code_challenge"] == ["challenge-1"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == ["https://app.example.com/callback/microsoft"]


def test_authorization_url_strips_the_authority_trailing_slash() -> None:
    provider, _ = make_provider(tenant="contoso", authority="https://login.example.com/")

    url = provider.authorization_url("state-1", "challenge-1")

    assert url.startswith("https://login.example.com/contoso/oauth2/v2.0/authorize?")
    assert "redirect_uri" not in url


def test_exchange_code_returns_the_oid_identity() -> None:
    provider, transport = make_provider(redirect_uri="https://app.example.com/callback/microsoft")

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.provider == "microsoft"
    assert identity.subject == "oid-123"
    assert identity.email == "ada@example.com"
    assert identity.email_verified is True
    assert identity.name == "Ada Lovelace"
    url, fields, headers = transport.posts[0]
    assert url == "https://login.microsoftonline.com/common/oauth2/v2.0/token"
    assert fields["grant_type"] == "authorization_code"
    assert fields["code_verifier"] == "verifier-1"
    assert fields["redirect_uri"] == "https://app.example.com/callback/microsoft"
    assert headers == {"Accept": "application/json"}
    assert transport.gets == ["https://login.microsoftonline.com/common/discovery/v2.0/keys"]


def test_exchange_code_trusts_an_explicit_email_verified_claim() -> None:
    provider, _ = make_provider(claims={"email_verified": True, "verified_primary_email": []})

    assert provider.exchange_code("code-1", "verifier-1").email_verified is True


def test_exchange_code_explicit_false_beats_the_verified_lists() -> None:
    provider, _ = make_provider(claims={"email_verified": False})

    assert provider.exchange_code("code-1", "verifier-1").email_verified is False


def test_exchange_code_accepts_a_verified_secondary_email() -> None:
    provider, _ = make_provider(
        claims={
            "verified_primary_email": [],
            "verified_secondary_email": ["ada@example.com"],
        }
    )

    assert provider.exchange_code("code-1", "verifier-1").email_verified is True


def test_exchange_code_without_verified_information_stays_unverified() -> None:
    provider, _ = make_provider(claims={"verified_primary_email": "ada@example.com"})

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.email_verified is False


def test_exchange_code_falls_back_to_the_preferred_username() -> None:
    provider, _ = make_provider(claims={"email": None, "preferred_username": "ada@contoso.example"})

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.email == "ada@contoso.example"
    assert identity.email_verified is False


@pytest.mark.parametrize("claims", [{"oid": ""}, {"email": None}])
def test_exchange_code_refuses_incomplete_claims(claims: Mapping[str, object]) -> None:
    provider, _ = make_provider(claims=claims)

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_a_tenant_that_does_not_match_the_issuer() -> None:
    provider, _ = make_provider(claims={"tid": "99999999-8888-7777-6666-555555555555"})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_an_issuer_on_another_host() -> None:
    provider, _ = make_provider(claims={"iss": f"https://evil.example.com/{TENANT_ID}/v2.0"})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_a_missing_tenant() -> None:
    provider, _ = make_provider(claims={"tid": ""})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_organizations_refuses_a_consumer_account() -> None:
    consumer_issuer = f"https://login.microsoftonline.com/{CONSUMER_TENANT_ID}/v2.0"
    provider, _ = make_provider(
        claims={"tid": CONSUMER_TENANT_ID, "iss": consumer_issuer},
        tenant="organizations",
    )

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_consumers_refuses_a_work_account() -> None:
    provider, _ = make_provider(tenant="consumers")

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_consumers_accepts_a_consumer_account() -> None:
    consumer_issuer = f"https://login.microsoftonline.com/{CONSUMER_TENANT_ID}/v2.0"
    provider, _ = make_provider(
        claims={"tid": CONSUMER_TENANT_ID, "iss": consumer_issuer},
        tenant="consumers",
    )

    assert provider.exchange_code("code-1", "verifier-1").subject == "oid-123"


def test_exchange_code_refuses_a_token_answer_without_an_id_token() -> None:
    provider, _ = make_provider(token_payload={"access_token": "ya29.test"})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")
