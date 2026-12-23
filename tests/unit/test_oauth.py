"""PKCE against the RFC 7636 vector, and the provider interface."""

import pytest
from nexy_auth.oauth import (
    OAuthIdentity,
    OAuthProvider,
    code_challenge,
    code_verifier,
    code_verifier_cookie,
)

# RFC 7636, Appendix B.
RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_code_challenge_matches_the_rfc_7636_vector() -> None:
    assert code_challenge(RFC_VERIFIER) == RFC_CHALLENGE


def test_code_verifier_is_url_safe_and_within_the_rfc_bounds() -> None:
    verifier = code_verifier()

    assert 43 <= len(verifier) <= 128
    assert code_challenge(verifier)


def test_two_verifiers_differ() -> None:
    assert code_verifier() != code_verifier()


def test_code_verifier_cookie_is_httponly_lax_and_secure() -> None:
    header = code_verifier_cookie("verifier-1", 600)

    assert header.startswith("nexy_auth.code_verifier=verifier-1")
    assert "HttpOnly" in header
    assert "SameSite=Lax" in header
    assert "Secure" in header
    assert "Max-Age=600" in header


def test_code_verifier_cookie_can_omit_secure_for_local_http() -> None:
    header = code_verifier_cookie("verifier-1", 600, secure=False)

    assert "Secure" not in header


@pytest.mark.parametrize(
    "verifier",
    ["short", "x" * 129, "space in the verifier " + "x" * 30, "x" * 42 + "\u00e9"],
)
def test_code_challenge_refuses_a_malformed_verifier(verifier: str) -> None:
    with pytest.raises(ValueError):
        code_challenge(verifier)


class FakeProvider:
    """A provider that conforms to the interface without inheriting from it."""

    name = "fake"

    def __init__(self) -> None:
        self.last_verifier: str | None = None

    def authorization_url(self, state: str, code_challenge: str) -> str:
        return f"https://provider.example/authorize?state={state}&code_challenge={code_challenge}"

    def exchange_code(self, code: str, code_verifier: str) -> OAuthIdentity:
        self.last_verifier = code_verifier
        return OAuthIdentity(
            provider=self.name,
            subject=code,
            email="ada@example.com",
            email_verified=True,
            name="Ada",
        )


def provider_name(provider: OAuthProvider) -> str:
    return provider.name


def test_a_provider_conforms_to_the_interface_by_shape() -> None:
    provider = FakeProvider()

    assert provider_name(provider) == "fake"
    assert "code_challenge=" in provider.authorization_url("state-1", "challenge-1")
    identity = provider.exchange_code("subject-1", RFC_VERIFIER)
    assert identity.subject == "subject-1"
    assert identity.email_verified is True
    assert provider.last_verifier == RFC_VERIFIER
