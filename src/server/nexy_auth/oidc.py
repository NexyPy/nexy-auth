"""Shared OpenID Connect verification: discovery keys, signature and claims.

A provider adapter differs in its endpoints and in how it reads claims,
but the trust steps are the same: split the ID token, select the RSA key
by kid, verify RS256, then check the issuer, the audience and the expiry.
Every refusal raises ProviderExchangeError, so a callback never signs in
a half-verified identity.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from nexy_auth.errors import ProviderExchangeError
from nexy_auth.ports import Clock, HttpTransport
from nexy_auth.rs256 import b64url_decode, decode_json_object, verify_rs256

IssuerCheck = Callable[[Mapping[str, object]], bool]


def verified_claims(
    transport: HttpTransport,
    jwks_uri: str,
    id_token: str,
    *,
    client_id: str,
    clock: Clock,
    issuer_ok: IssuerCheck,
) -> Mapping[str, object]:
    """Verify an ID token end to end and return its claims."""
    header, claims, signature, signing_input = split_jwt(id_token)
    jwk = find_key(transport, jwks_uri, text(header, "kid"))
    modulus, exponent = rsa_numbers(jwk)
    if not verify_rs256(signing_input, signature, modulus, exponent):
        raise ProviderExchangeError
    if not issuer_ok(claims):
        raise ProviderExchangeError
    check_audience_and_expiry(claims, client_id, clock)
    return claims


def check_audience_and_expiry(claims: Mapping[str, object], client_id: str, clock: Clock) -> None:
    """Refuse an audience that is not this client or an expiry in the past."""
    audience = claims.get("aud")
    if isinstance(audience, str):
        audience_ok = audience == client_id
    elif isinstance(audience, list):
        audience_ok = client_id in audience
    else:
        audience_ok = False
    if not audience_ok:
        raise ProviderExchangeError
    expires = claims.get("exp")
    if not isinstance(expires, (int, float)) or isinstance(expires, bool):
        raise ProviderExchangeError
    if expires <= clock.now().timestamp():
        raise ProviderExchangeError


def find_key(transport: HttpTransport, jwks_uri: str, kid: str) -> Mapping[str, object]:
    """Fetch the JWKS document and return the RSA key of the token's kid."""
    document = transport.get_json(jwks_uri, {"Accept": "application/json"})
    keys = document.get("keys") if isinstance(document, Mapping) else None
    for key in keys if isinstance(keys, list) else []:
        if isinstance(key, Mapping) and text(key, "kid") == kid and text(key, "kty") == "RSA":
            return key
    raise ProviderExchangeError


def split_jwt(token: str) -> tuple[Mapping[str, object], Mapping[str, object], bytes, bytes]:
    """Split a compact JWT into its header, claims, signature and signing input."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ProviderExchangeError
    try:
        header = decode_json_object(parts[0])
        claims = decode_json_object(parts[1])
        signature = b64url_decode(parts[2])
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    except ValueError:
        raise ProviderExchangeError from None
    return header, claims, signature, signing_input


def rsa_numbers(jwk: Mapping[str, object]) -> tuple[int, int]:
    """Return the modulus and exponent of a JWK, or (0, 0) when unreadable."""
    try:
        modulus = int.from_bytes(b64url_decode(text(jwk, "n")), "big")
        exponent = int.from_bytes(b64url_decode(text(jwk, "e")), "big")
    except ValueError:
        return 0, 0
    return modulus, exponent


def required_text(payload: Mapping[str, object], key: str) -> str:
    """Return a non-empty string field, or refuse the provider answer."""
    value = text(payload, key)
    if not value:
        raise ProviderExchangeError
    return value


def text(payload: Mapping[str, object], key: str) -> str:
    """Return a string field, or an empty string when it is not one."""
    value = payload.get(key)
    return value if isinstance(value, str) else ""
