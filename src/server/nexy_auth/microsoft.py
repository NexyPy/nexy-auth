"""The Microsoft Entra ID provider adapter.

Sources: Microsoft's identity platform documentation and better-auth's
microsoft-entra-id provider, read on 2026-12-23. Endpoints are built
from the authority and tenant instead of a discovery fetch. The issuer
embeds the tenant, so the tid claim must name the tenant in the issuer,
the organizations endpoint refuses personal accounts and the consumers
endpoint accepts only them. The stable subject is the oid claim.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlencode

from nexy_auth.errors import ProviderExchangeError
from nexy_auth.oauth import OAuthIdentity
from nexy_auth.oidc import text, verified_claims
from nexy_auth.ports import Clock, HttpTransport

DEFAULT_AUTHORITY = "https://login.microsoftonline.com"
CONSUMER_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad"
SCOPES = ("openid", "profile", "email", "User.Read", "offline_access")


class MicrosoftProvider:
    """Sign in with Microsoft Entra ID through the authorization code flow."""

    name = "microsoft"

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        transport: HttpTransport,
        clock: Clock,
        tenant: str = "common",
        authority: str = DEFAULT_AUTHORITY,
        redirect_uri: str | None = None,
    ) -> None:
        self._client_id = client_id
        self._client_secret = client_secret
        self._transport = transport
        self._clock = clock
        self._tenant = tenant
        self._authority = authority.rstrip("/")
        self._redirect_uri = redirect_uri

    def authorization_url(self, state: str, code_challenge: str) -> str:
        """Build the Entra consent URL for this tenant."""
        params = [
            ("client_id", self._client_id),
            ("response_type", "code"),
            ("scope", " ".join(SCOPES)),
            ("state", state),
            ("code_challenge", code_challenge),
            ("code_challenge_method", "S256"),
        ]
        if self._redirect_uri is not None:
            params.append(("redirect_uri", self._redirect_uri))
        endpoint = f"{self._authority}/{self._tenant}/oauth2/v2.0/authorize"
        return f"{endpoint}?{urlencode(params)}"

    def exchange_code(self, code: str, code_verifier: str) -> OAuthIdentity:
        """Exchange the code and turn the verified ID token claims into an identity."""
        id_token = self._exchange_token(code, code_verifier)
        jwks_uri = f"{self._authority}/{self._tenant}/discovery/v2.0/keys"
        claims = verified_claims(
            self._transport,
            jwks_uri,
            id_token,
            client_id=self._client_id,
            clock=self._clock,
            issuer_ok=self._issuer_matches,
        )
        return _identity_from_claims(claims)

    def _exchange_token(self, code: str, code_verifier: str) -> str:
        """Swap the code for an ID token at this tenant's token endpoint."""
        fields = {
            "client_id": self._client_id,
            "client_secret": self._client_secret,
            "code": code,
            "code_verifier": code_verifier,
            "grant_type": "authorization_code",
        }
        if self._redirect_uri is not None:
            fields["redirect_uri"] = self._redirect_uri
        endpoint = f"{self._authority}/{self._tenant}/oauth2/v2.0/token"
        payload = self._transport.post_form(endpoint, fields, {"Accept": "application/json"})
        id_token = text(payload, "id_token")
        if not id_token:
            raise ProviderExchangeError
        return id_token

    def _issuer_matches(self, claims: Mapping[str, object]) -> bool:
        """Say whether the issuer names this token's tenant and account class fits."""
        tenant_id = text(claims, "tid")
        if not tenant_id:
            return False
        if text(claims, "iss") != f"{self._authority}/{tenant_id}/v2.0":
            return False
        if self._tenant == "organizations" and tenant_id == CONSUMER_TENANT_ID:
            return False
        return not (self._tenant == "consumers" and tenant_id != CONSUMER_TENANT_ID)


def _identity_from_claims(claims: Mapping[str, object]) -> OAuthIdentity:
    """Turn verified claims into an identity, refusing a missing oid or email."""
    subject = text(claims, "oid")
    email = text(claims, "email") or text(claims, "preferred_username")
    if not subject or not email:
        raise ProviderExchangeError
    return OAuthIdentity(
        provider="microsoft",
        subject=subject,
        email=email,
        email_verified=_email_verified(claims, email),
        name=text(claims, "name") or None,
    )


def _email_verified(claims: Mapping[str, object], email: str) -> bool:
    """Say whether Microsoft verified this email address.

    Entra ID sends email_verified only when the optional claim is
    configured; otherwise the verified primary and secondary email lists
    are the evidence. An explicit false claim wins over both lists.
    """
    if "email_verified" in claims:
        return claims.get("email_verified") is True
    for key in ("verified_primary_email", "verified_secondary_email"):
        values = claims.get(key)
        if isinstance(values, list) and email in values:
            return True
    return False
