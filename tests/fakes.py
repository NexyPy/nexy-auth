"""Test doubles shared by the unit tests.

They implement the ports of nexy_auth in memory, so a test sets up its own
data and leaves nothing behind.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timedelta

from nexy_auth.models import (
    Credential,
    OAuthAccount,
    OAuthState,
    Session,
    SignInCode,
    User,
    VerificationPurpose,
    VerificationToken,
)


class FakeClock:
    """A clock the test moves by hand."""

    def __init__(self, now: datetime) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


class InMemoryUserStore:
    """A user store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.users: dict[str, User] = {}

    def find_by_id(self, user_id: str) -> User | None:
        return self.users.get(user_id)

    def find_by_email(self, email: str) -> User | None:
        return next((row for row in self.users.values() if row.email == email), None)

    def add(self, user: User) -> None:
        self.users[user.id] = user

    def update(self, user: User) -> None:
        self.users[user.id] = user


class InMemoryCredentialStore:
    """A credential store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.credentials: dict[str, Credential] = {}

    def find_by_user_id(self, user_id: str) -> Credential | None:
        return next((row for row in self.credentials.values() if row.user_id == user_id), None)

    def add(self, credential: Credential) -> None:
        self.credentials[credential.id] = credential

    def update(self, credential: Credential) -> None:
        self.credentials[credential.id] = credential


class InMemorySessionStore:
    """A session store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.sessions: dict[str, Session] = {}

    def add(self, session: Session) -> None:
        self.sessions[session.id] = session

    def find_by_digest(self, token_digest: str) -> Session | None:
        return next(
            (row for row in self.sessions.values() if row.token_digest == token_digest), None
        )

    def find_for_user(self, user_id: str) -> list[Session]:
        return [row for row in self.sessions.values() if row.user_id == user_id]

    def update(self, session: Session) -> None:
        self.sessions[session.id] = session

    def remove(self, session_id: str) -> None:
        self.sessions.pop(session_id, None)

    def remove_for_user(self, user_id: str) -> None:
        for session_id in [key for key, row in self.sessions.items() if row.user_id == user_id]:
            del self.sessions[session_id]


class InMemoryVerificationTokenStore:
    """A one-time token store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.tokens: dict[str, VerificationToken] = {}

    def add(self, token: VerificationToken) -> None:
        self.tokens[token.id] = token

    def find_by_digest(self, token_digest: str) -> VerificationToken | None:
        return next((row for row in self.tokens.values() if row.token_digest == token_digest), None)

    def remove(self, token_id: str) -> None:
        self.tokens.pop(token_id, None)

    def remove_for_user(self, user_id: str, purpose: VerificationPurpose) -> None:
        for token_id in [
            key
            for key, row in self.tokens.items()
            if row.user_id == user_id and row.purpose is purpose
        ]:
            del self.tokens[token_id]


class RecordingMailer:
    """A mailer that records what it would have sent."""

    def __init__(self) -> None:
        self.verifications: list[tuple[str, str]] = []
        self.resets: list[tuple[str, str]] = []
        self.codes: list[tuple[str, str]] = []

    def send_verification(self, to: str, token: str) -> None:
        self.verifications.append((to, token))

    def send_password_reset(self, to: str, token: str) -> None:
        self.resets.append((to, token))

    def send_sign_in_code(self, to: str, code: str) -> None:
        self.codes.append((to, code))


class InMemoryOAuthAccountStore:
    """An OAuth account store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.accounts: dict[str, OAuthAccount] = {}

    def find(self, provider: str, subject: str) -> OAuthAccount | None:
        return next(
            (
                row
                for row in self.accounts.values()
                if row.provider == provider and row.subject == subject
            ),
            None,
        )

    def add(self, account: OAuthAccount) -> None:
        self.accounts[account.id] = account


class InMemoryOAuthStateStore:
    """An OAuth state store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.states: dict[str, OAuthState] = {}

    def add(self, state: OAuthState) -> None:
        self.states[state.id] = state

    def find_by_digest(self, state_digest: str) -> OAuthState | None:
        return next((row for row in self.states.values() if row.state_digest == state_digest), None)

    def remove(self, state_id: str) -> None:
        self.states.pop(state_id, None)


class InMemorySignInCodeStore:
    """A sign-in code store that keeps rows in a dictionary."""

    def __init__(self) -> None:
        self.codes: dict[str, SignInCode] = {}

    def add(self, code: SignInCode) -> None:
        self.codes[code.id] = code

    def find_by_email(self, email: str) -> SignInCode | None:
        return next((row for row in self.codes.values() if row.email == email), None)

    def update(self, code: SignInCode) -> None:
        self.codes[code.id] = code

    def remove(self, code_id: str) -> None:
        self.codes.pop(code_id, None)

    def remove_for_email(self, email: str) -> None:
        for code_id in [key for key, row in self.codes.items() if row.email == email]:
            del self.codes[code_id]


def make_user(
    now: datetime,
    user_id: str = "user-1",
    email: str = "ada@example.com",
    email_verified: bool = False,
) -> User:
    """Build a user row for a test."""
    return User(
        id=user_id,
        name="Ada",
        email=email,
        email_verified=email_verified,
        image=None,
        created_at=now,
        updated_at=now,
    )


# A throwaway 2048-bit RSA key that exists only to sign test ID tokens.
TEST_RSA_N = int(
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
TEST_RSA_E = 65537
TEST_RSA_D = int(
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


def b64url_encode(raw: bytes) -> str:
    """Encode bytes as an unpadded base64url segment."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def rsa_jwk(kid: str = "test-key") -> dict[str, object]:
    """Build the public JWK of the test key."""
    size = (TEST_RSA_N.bit_length() + 7) // 8
    return {
        "kty": "RSA",
        "kid": kid,
        "n": b64url_encode(TEST_RSA_N.to_bytes(size, "big")),
        "e": b64url_encode(TEST_RSA_E.to_bytes(3, "big")),
    }


def sign_id_token(claims: Mapping[str, object], kid: str = "test-key") -> str:
    """Sign claims as an RS256 ID token with the test key."""
    header = b64url_encode(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode())
    payload = b64url_encode(json.dumps(dict(claims)).encode())
    signing_input = f"{header}.{payload}".encode()
    suffix = bytes.fromhex("3031300d060960864801650304020105000420")
    suffix += hashlib.sha256(signing_input).digest()
    size = (TEST_RSA_N.bit_length() + 7) // 8
    encoded = b"\x00\x01" + b"\xff" * (size - len(suffix) - 3) + b"\x00" + suffix
    signature = pow(int.from_bytes(encoded, "big"), TEST_RSA_D, TEST_RSA_N).to_bytes(size, "big")
    return f"{header}.{payload}.{b64url_encode(signature)}"


TEST_EC_PEM = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgRD34vfppCZNGBZBP
liHieAtw8O6lSheSSIjnqsdFeg+hRANCAAS2/NDP3R2OW81C6Ihaje1LRAT2Tnit
gndDpYeTtFNfeMmFzuTOvtO5YzlvpKbsiRNAlKEJwr7FaOIXaxkxSlCh
-----END PRIVATE KEY-----
"""

TEST_EC384_PEM = """-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAFRQCeTivdVHj237zO
u3IUoaDJr2SUIz5TvjeN0dra2iTRliUns309YFbAPU6FefahZANiAARiL77HSdni
p9qS8fcDUEVhrOAh8o5qkWDOhlNBNlrf6Gh/rSE+6v1ALAO+jWLPxDFkmZwffXTt
LGh7esZRHqKdq6xErtPhOJ7TwnMB3F2LxqnpagrmKD97aQM2E5f0Hfk=
-----END PRIVATE KEY-----
"""
