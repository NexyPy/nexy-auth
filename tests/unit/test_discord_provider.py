"""The Discord adapter exchanges a code and reads the current user."""

from collections.abc import Mapping
from urllib.parse import parse_qs, urlparse

import pytest
from nexy_auth.discord import AUTHORIZE_URL, EXCHANGE_URL, USER_URL, DiscordProvider
from nexy_auth.errors import ProviderExchangeError

TOKEN = {"access_token": "discord-token", "token_type": "Bearer"}
PROFILE = {
    "id": "123456789",
    "username": "ada",
    "global_name": "Ada Lovelace",
    "email": "ada@example.com",
    "verified": True,
    "avatar": None,
}


class FakeTransport:
    """A transport that answers canned payloads and records the calls."""

    def __init__(self, token: Mapping[str, object], profile: object) -> None:
        self._token = token
        self._profile = profile
        self.posts: list[tuple[str, Mapping[str, str], Mapping[str, str]]] = []
        self.gets: list[tuple[str, Mapping[str, str]]] = []

    def post_form(
        self, url: str, fields: Mapping[str, str], headers: Mapping[str, str]
    ) -> Mapping[str, object]:
        self.posts.append((url, fields, headers))
        return self._token

    def get_json(self, url: str, headers: Mapping[str, str]) -> object:
        self.gets.append((url, headers))
        return self._profile


def make_provider(
    token: Mapping[str, object] = TOKEN,
    profile: object = PROFILE,
    redirect_uri: str | None = None,
) -> tuple[DiscordProvider, FakeTransport]:
    transport = FakeTransport(token=token, profile=profile)
    provider = DiscordProvider(
        client_id="client-1",
        client_secret="secret-1",
        transport=transport,
        redirect_uri=redirect_uri,
    )
    return provider, transport


def test_authorization_url_carries_scopes_state_and_pkce() -> None:
    provider, _ = make_provider(redirect_uri="https://app.example.com/callback/discord")

    url = provider.authorization_url("state-1", "challenge-1")
    query = parse_qs(urlparse(url).query)

    assert url.startswith(f"{AUTHORIZE_URL}?")
    assert query["client_id"] == ["client-1"]
    assert query["response_type"] == ["code"]
    assert query["scope"] == ["identify email"]
    assert query["state"] == ["state-1"]
    assert query["code_challenge"] == ["challenge-1"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == ["https://app.example.com/callback/discord"]


def test_authorization_url_omits_the_redirect_uri_by_default() -> None:
    provider, _ = make_provider()

    query = parse_qs(urlparse(provider.authorization_url("state-1", "challenge-1")).query)

    assert "redirect_uri" not in query


def test_exchange_code_returns_the_discord_identity() -> None:
    provider, transport = make_provider(redirect_uri="https://app.example.com/callback/discord")

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.provider == "discord"
    assert identity.subject == "123456789"
    assert identity.email == "ada@example.com"
    assert identity.email_verified is True
    assert identity.name == "Ada Lovelace"
    url, fields, headers = transport.posts[0]
    assert url == EXCHANGE_URL
    assert fields == {
        "client_id": "client-1",
        "client_secret": "secret-1",
        "grant_type": "authorization_code",
        "code": "code-1",
        "code_verifier": "verifier-1",
        "redirect_uri": "https://app.example.com/callback/discord",
    }
    assert headers == {"Accept": "application/json"}
    assert transport.gets == [(USER_URL, {"Authorization": "Bearer discord-token"})]


def test_exchange_code_falls_back_to_the_username_and_unverified() -> None:
    profile = {**PROFILE, "global_name": None, "verified": False}
    provider, _ = make_provider(profile=profile)

    identity = provider.exchange_code("code-1", "verifier-1")

    assert identity.name == "ada"
    assert identity.email_verified is False


def test_exchange_code_without_any_display_name_has_no_name() -> None:
    profile = {**PROFILE, "global_name": None, "username": ""}
    provider, _ = make_provider(profile=profile)

    assert provider.exchange_code("code-1", "verifier-1").name is None


@pytest.mark.parametrize("token", [{"error": "invalid_grant"}, {}])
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


def test_exchange_code_refuses_a_profile_without_a_string_id() -> None:
    provider, _ = make_provider(profile={**PROFILE, "id": 123456789})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")


def test_exchange_code_refuses_a_profile_without_an_email() -> None:
    provider, _ = make_provider(profile={**PROFILE, "email": None})

    with pytest.raises(ProviderExchangeError):
        provider.exchange_code("code-1", "verifier-1")
