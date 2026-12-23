"""The Discord provider adapter.

Sources: Discord's OAuth2 documentation and better-auth's discord
provider, read on 2026-12-23. The code is exchanged at the token
endpoint, then the current user is read from /users/@me with the
access token. The subject is the user's id, the name prefers the
global display name over the username, and the verified flag is
Discord's own.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlencode

from nexy_auth.errors import ProviderExchangeError
from nexy_auth.oauth import OAuthIdentity
from nexy_auth.oidc import text
from nexy_auth.ports import HttpTransport

AUTHORIZE_URL = "https://discord.com/api/oauth2/authorize"
EXCHANGE_URL = "https://discord.com/api/oauth2/token"
USER_URL = "https://discord.com/api/users/@me"
DEFAULT_SCOPES = ("identify", "email")


class DiscordProvider:
    """Sign in with Discord through an injected HTTP transport."""

    name = "discord"

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        transport: HttpTransport,
        redirect_uri: str | None = None,
        scopes: tuple[str, ...] = DEFAULT_SCOPES,
        prompt: str = "consent",
    ) -> None:
        self._client_id = client_id
        self._client_secret = client_secret
        self._transport = transport
        self._redirect_uri = redirect_uri
        self._scopes = scopes
        self._prompt = prompt

    def authorization_url(self, state: str, code_challenge: str) -> str:
        """Build the Discord consent URL carrying the state and the PKCE challenge."""
        params = [
            ("client_id", self._client_id),
            ("response_type", "code"),
            ("scope", " ".join(self._scopes)),
            ("state", state),
            ("prompt", self._prompt),
            ("code_challenge", code_challenge),
            ("code_challenge_method", "S256"),
        ]
        if self._redirect_uri is not None:
            params.append(("redirect_uri", self._redirect_uri))
        return f"{AUTHORIZE_URL}?{urlencode(params)}"

    def exchange_code(self, code: str, code_verifier: str) -> OAuthIdentity:
        """Exchange the code, then read the current user."""
        fields = {
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": code_verifier,
        }
        if self._redirect_uri is not None:
            fields["redirect_uri"] = self._redirect_uri
        payload = self._transport.post_form(EXCHANGE_URL, fields, {"Accept": "application/json"})
        access_token = text(payload, "access_token")
        if not access_token:
            raise ProviderExchangeError
        headers = {"Authorization": f"Bearer {access_token}"}
        profile = self._transport.get_json(USER_URL, headers)
        if not isinstance(profile, Mapping):
            raise ProviderExchangeError
        return _identity_from_profile(profile)


def _identity_from_profile(profile: Mapping[str, object]) -> OAuthIdentity:
    """Turn a Discord user object into an identity, refusing a missing id or email."""
    subject = text(profile, "id")
    email = text(profile, "email")
    if not subject or not email:
        raise ProviderExchangeError
    return OAuthIdentity(
        provider="discord",
        subject=subject,
        email=email,
        email_verified=profile.get("verified") is True,
        name=text(profile, "global_name") or text(profile, "username") or None,
    )
