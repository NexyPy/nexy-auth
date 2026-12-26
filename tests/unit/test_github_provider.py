"""The GitHub adapter exchanges a code and reads the verified primary email."""

from collections.abc import Mapping
from urllib.parse import parse_qs, urlparse

import pytest
from nexy_auth.errors import ProviderExchangeError
from nexy_auth.github import EMAILS_URL, EXCHANGE_URL, USER_URL, GitHubProvider

TOKEN = {"access_token": "gho_test", "token_type": "bearer"}
PROFILE = {"id": 42, "login": "ada", "name": "Ada Lovelace", "email": None}
PRIMARY_VERIFIED = [
    {"email": "ada@example.com", "primary": True, "verified": True, "visibility": "private"}
]


class FakeTransport:
    """A transport that answers canned payloads and records the calls."""

    def __init__(
        self,
        token: Mapping[str, object],
        profile: object,
        emails: object,
    ) -> None:
        self._token = token
        self._profile = profile
        self._emails = emails
        self.posts: list[tuple[str, Mapping[str, str], Mapping[str, str]]] = []
        self.gets: list[tuple[str, Mapping[str, str]]] = []

    def post_form(
        self, url: str, fields: Mapping[str, str], headers: Mapping[str, str]
    ) -> Mapping[str, object]:
        self.posts.append((url, fields, headers))
        return self._token

    def get_json(self, url: str, headers: Mapping[str, str]) -> object:
        self.gets.append((url, headers))
        return self._profile if url == USER_URL else self._emails


def make_provider(
    token: Mapping[str, object] = TOKEN,
    profile: object = PROFILE,
    emails: object = PRIMARY_VERIFIED,
    redirect_uri: str | None = None,
) -> tuple[GitHubProvider, FakeTransport]:
    transport = FakeTransport(token=token, profile=profile, emails=emails)
    provider = GitHubProvider(
        client_id="client-1",
        client_secret="secret-1",
        transport=transport,
        redirect_uri=redirect_uri,
    )
    return provider, transport


def test_authorization_url_carries_the_pkce_challenge_and_state() -> None:
    provider, _ = make_provider(redirect_uri="https://app.example.com/callback/github")

    query = parse_qs(urlparse(provider.authorization_url("state-1", "challenge-1")).query)

    assert query["client_id"] == ["client-1"]
    assert query["scope"] == ["read:user user:email"]
    assert query["state"] == ["state-1"]
    assert query["code_challenge"] == ["challenge-1"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == ["https://app.example.com/callback/github"]


def test_authorization_url_omits_the_redirect_uri_by_default() -> None:
    provider, _ = make_provider()

    query = parse_qs(urlparse(provider.authorization_url("state-1", "challenge-1")).query)

    assert "redirect_uri" not in query


def test_exchange_code_returns_the_primary_verified_email() -> None:
    provider, transport = make_provider()

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.provider == "github"
    assert identity.subject == "42"
    assert identity.email == "ada@example.com"
    assert identity.email_verified is True
    assert identity.name == "Ada Lovelace"
    url, fields, headers = transport.posts[0]
    assert url == EXCHANGE_URL
    assert fields == {
        "client_id": "client-1",
        "client_secret": "secret-1",
        "code": "code-1",
        "code_verifier": "verifier-1",
    }
    assert headers == {"Accept": "application/json"}
    assert [called for called, _ in transport.gets] == [USER_URL, EMAILS_URL]
    assert transport.gets[0][1]["Authorization"] == "Bearer gho_test"
    assert transport.gets[0][1]["Accept"] == "application/vnd.github+json"
    assert transport.gets[0][1]["X-GitHub-Api-Version"]


def test_exchange_code_sends_the_redirect_uri_when_configured() -> None:
    provider, transport = make_provider(redirect_uri="https://app.example.com/callback/github")

    provider.exchange_code("code-1", "verifier-1")

    assert transport.posts[0][1]["redirect_uri"] == "https://app.example.com/callback/github"


@pytest.mark.parametrize("token", [{"error": "bad_verification_code"}, {}])
def test_exchange_code_refuses_a_token_answer_without_a_token(
    token: Mapping[str, object],
) -> None:
    provider, _ = make_provider(token=token)

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_a_profile_that_is_not_an_object() -> None:
    provider, _ = make_provider(profile="not-a-profile")

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_a_profile_without_a_numeric_id() -> None:
    provider, _ = make_provider(profile={**PROFILE, "id": "42"})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_prefers_a_verified_email_over_an_unverified_primary() -> None:
    emails = [
        "junk-entry",
        {"email": "primary@example.com", "primary": True, "verified": False},
        {"email": "second@example.com", "primary": False, "verified": True},
    ]
    provider, _ = make_provider(emails=emails)

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.email == "second@example.com"
    assert identity.email_verified is True


def test_exchange_code_falls_back_to_the_unverified_primary_email() -> None:
    emails = [{"email": "primary@example.com", "primary": True, "verified": False}]
    provider, _ = make_provider(emails=emails)

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.email == "primary@example.com"
    assert identity.email_verified is False


def test_exchange_code_falls_back_to_the_profile_email_without_an_email_list() -> None:
    profile = {**PROFILE, "name": None, "email": "ada@profile.example"}
    provider, _ = make_provider(profile=profile, emails={"message": "not-a-list"})

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.email == "ada@profile.example"
    assert identity.email_verified is False
    assert identity.name == "ada"


def test_exchange_code_refuses_an_identity_without_any_email() -> None:
    provider, _ = make_provider(emails=[])

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_uses_the_profile_email_when_no_entry_is_primary() -> None:
    profile = {**PROFILE, "email": "ada@profile.example"}
    emails = [{"email": "secondary@example.com", "primary": False, "verified": False}]
    provider, _ = make_provider(profile=profile, emails=emails)

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.email == "ada@profile.example"
    assert identity.email_verified is False
