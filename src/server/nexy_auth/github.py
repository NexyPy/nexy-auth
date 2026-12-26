"""The GitHub provider adapter.

Sources: GitHub's OAuth documentation ("Authorizing OAuth apps" and the
REST "emails" endpoints), read on 2026-12-23. GitHub supports PKCE with
S256; the code is exchanged at /login/oauth/access_token, and the user
and their emails are read from the API with the access token.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlencode

from nexy_auth.errors import ProviderExchangeError
from nexy_auth.oauth import OAuthIdentity
from nexy_auth.ports import HttpTransport

AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
EXCHANGE_URL = "https://github.com/login/oauth/access_token"
USER_URL = "https://api.github.com/user"
EMAILS_URL = "https://api.github.com/user/emails"
API_VERSION = "2026-03-10"
DEFAULT_SCOPES = ("read:user", "user:email")


class GitHubProvider:
    """Sign in with GitHub through an injected HTTP transport."""

    name = "github"

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        transport: HttpTransport,
        redirect_uri: str | None = None,
        scopes: tuple[str, ...] = DEFAULT_SCOPES,
    ) -> None:
        self._client_id = client_id
        self._client_secret = client_secret
        self._transport = transport
        self._redirect_uri = redirect_uri
        self._scopes = scopes

    def authorization_url(self, state: str, code_challenge: str) -> str:
        """Build the GitHub consent URL carrying the state and the PKCE challenge."""
        params = [
            ("client_id", self._client_id),
            ("scope", " ".join(self._scopes)),
            ("state", state),
            ("code_challenge", code_challenge),
            ("code_challenge_method", "S256"),
        ]
        if self._redirect_uri is not None:
            params.append(("redirect_uri", self._redirect_uri))
        return f"{AUTHORIZE_URL}?{urlencode(params)}"

    def exchange_code(self, code: str, code_verifier: str) -> OAuthIdentity:
        """Exchange the code, then read the profile and its email addresses."""
        access_token = self._exchange_token(code, code_verifier)
        headers = self._api_headers(access_token)
        profile = self._transport.get_json(USER_URL, headers)
        if not isinstance(profile, Mapping):
            raise ProviderExchangeError
        subject = _subject(profile)
        emails = self._transport.get_json(EMAILS_URL, headers)
        email, verified = _pick_email(emails, _text(profile, "email"))
        name = _text(profile, "name") or _text(profile, "login")
        return OAuthIdentity(
            provider=self.name,
            subject=subject,
            email=email,
            email_verified=verified,
            name=name or None,
        )

    def _exchange_token(self, code: str, code_verifier: str) -> str:
        fields = {
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "code": code,
            "code_verifier": code_verifier,
        }
        if self._redirect_uri is not None:
            fields["redirect_uri"] = self._redirect_uri
        payload = self._transport.post_form(EXCHANGE_URL, fields, {"Accept": "application/json"})
        access_token = _text(payload, "access_token")
        if not access_token:
            raise ProviderExchangeError
        return access_token

    def _api_headers(self, access_token: str) -> dict[str, str]:
        return {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {access_token}",
            "X-GitHub-Api-Version": API_VERSION,
        }


def _subject(profile: Mapping[str, object]) -> str:
    """Return the numeric GitHub user id as text, or refuse the profile."""
    raw = profile.get("id")
    if type(raw) is not int:
        raise ProviderExchangeError
    return str(raw)


def _pick_email(payload: object, fallback: str) -> tuple[str, bool]:
    """Pick the primary verified address, then any verified, then the primary."""
    entries = payload if isinstance(payload, list) else []
    typed = [entry for entry in entries if isinstance(entry, Mapping)]
    for entry in typed:
        if _flag(entry, "primary") and _flag(entry, "verified") and _text(entry, "email"):
            return _text(entry, "email"), True
    for entry in typed:
        if _flag(entry, "verified") and _text(entry, "email"):
            return _text(entry, "email"), True
    for entry in typed:
        if _flag(entry, "primary") and _text(entry, "email"):
            return _text(entry, "email"), False
    if fallback:
        return fallback, False
    raise ProviderExchangeError


def _text(payload: Mapping[str, object], key: str) -> str:
    """Return a string field, or an empty string when it is not one."""
    value = payload.get(key)
    return value if isinstance(value, str) else ""


def _flag(payload: Mapping[str, object], key: str) -> bool:
    """Say whether a field is exactly the JSON value true."""
    return payload.get(key) is True
