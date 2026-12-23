"""Every HTTP endpoint wires its request to a service and maps refusals to statuses."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlencode, urlparse

from nexy_auth.apple import AppleProvider
from nexy_auth.email_password import EmailPasswordService
from nexy_auth.endpoints import Auth
from nexy_auth.http import DEFAULT_MAX_BODY_BYTES, Request, Response
from nexy_auth.oauth import OAuthIdentity, code_challenge
from nexy_auth.oauth_sign_in import OAuthSignIn
from nexy_auth.oauth_state import OAuthStates
from nexy_auth.password import Argon2idHasher
from nexy_auth.password_reset import PasswordResetService
from nexy_auth.passwordless import PasswordlessSignIn
from nexy_auth.rate_limit import FixedWindowRateLimiter
from nexy_auth.router import Router
from nexy_auth.session import COOKIE_NAME, SessionService
from nexy_auth.tokens import OneTimeTokens
from nexy_auth.verification import EmailVerificationService

from fakes import (
    TEST_EC_PEM,
    FakeClock,
    InMemoryCredentialStore,
    InMemoryOAuthAccountStore,
    InMemoryOAuthStateStore,
    InMemorySessionStore,
    InMemorySignInCodeStore,
    InMemoryUserStore,
    InMemoryVerificationTokenStore,
    RecordingMailer,
    rsa_jwk,
    sign_id_token,
)

ORIGIN = "https://app.example.com"
PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "a new correct horse battery"
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
HASHER = Argon2idHasher(memory_cost_kib=8192, time_cost=1)
SIGN_UP = {"name": "Ada", "email": "ada@example.com", "password": PASSWORD}


class StubProvider:
    """A provider that records the code exchange."""

    name = "github"

    def __init__(self) -> None:
        self.exchanges: list[tuple[str, str]] = []

    def authorization_url(self, state: str, code_challenge: str) -> str:
        return f"https://provider.example/authorize?state={state}&code_challenge={code_challenge}"

    def exchange_code(self, code: str, code_verifier: str) -> OAuthIdentity:
        self.exchanges.append((code, code_verifier))
        return OAuthIdentity(
            provider=self.name,
            subject="subject-1",
            email="ada@example.com",
            email_verified=True,
            name="Ada",
        )


class StubAppleTransport:
    """A transport that answers Apple's token endpoint with a signed ID token."""

    def __init__(self) -> None:
        self.posts: list[tuple[str, Mapping[str, str], Mapping[str, str]]] = []
        claims = {
            "iss": "https://appleid.apple.com",
            "aud": "client-1",
            "sub": "apple-123",
            "email": "ada@privaterelay.appleid.example",
            "email_verified": "true",
            "exp": int(NOW.timestamp()) + 600,
        }
        self._token = sign_id_token(claims)

    def post_form(
        self, url: str, fields: Mapping[str, str], headers: Mapping[str, str]
    ) -> Mapping[str, object]:
        self.posts.append((url, fields, headers))
        return {"id_token": self._token}

    def get_json(self, _url: str, _headers: Mapping[str, str]) -> object:
        return {"keys": [rsa_jwk()]}


@dataclass
class Runtime:
    router: Router
    service: EmailPasswordService
    session_service: SessionService
    oauth_states: OAuthStates
    oauth_state_store: InMemoryOAuthStateStore
    provider: StubProvider
    apple: AppleProvider
    apple_transport: StubAppleTransport
    users: InMemoryUserStore
    credentials: InMemoryCredentialStore
    sessions: InMemorySessionStore
    oauth_accounts: InMemoryOAuthAccountStore
    tokens: InMemoryVerificationTokenStore
    mailer: RecordingMailer


def make_runtime(limit: int = 100, max_body: int = DEFAULT_MAX_BODY_BYTES) -> Runtime:
    clock = FakeClock(NOW)
    users = InMemoryUserStore()
    credentials = InMemoryCredentialStore()
    session_store = InMemorySessionStore()
    session_service = SessionService(store=session_store, clock=clock, secure_cookie=False)
    service = EmailPasswordService(
        users=users,
        credentials=credentials,
        sessions=session_service,
        hasher=HASHER,
        clock=clock,
        limiter=FixedWindowRateLimiter(clock=clock, limit=limit),
    )
    token_store = InMemoryVerificationTokenStore()
    tokens = OneTimeTokens(store=token_store, clock=clock, lifetime=timedelta(hours=1))
    mailer = RecordingMailer()
    oauth_state_store = InMemoryOAuthStateStore()
    oauth_states = OAuthStates(store=oauth_state_store, clock=clock)
    oauth_accounts = InMemoryOAuthAccountStore()
    provider = StubProvider()
    apple_transport = StubAppleTransport()
    apple = AppleProvider(
        client_id="client-1",
        team_id="TEAMID1234",
        key_id="KEYID12345",
        private_key_pem=TEST_EC_PEM,
        transport=apple_transport,
        clock=clock,
        redirect_uri="https://app.example.com/callback/apple",
    )
    auth = Auth(
        users=users,
        email_password=service,
        sessions=session_service,
        verification=EmailVerificationService(
            users=users, tokens=tokens, mailer=mailer, clock=clock
        ),
        password_reset=PasswordResetService(
            users=users,
            credentials=credentials,
            sessions=session_service,
            tokens=tokens,
            mailer=mailer,
            hasher=HASHER,
        ),
        providers={provider.name: provider, apple.name: apple},
        oauth_states=oauth_states,
        oauth_sign_in=OAuthSignIn(
            users=users, accounts=oauth_accounts, sessions=session_service, clock=clock
        ),
        passwordless=PasswordlessSignIn(
            users=users,
            codes=InMemorySignInCodeStore(),
            sessions=session_service,
            mailer=mailer,
            hasher=HASHER,
            clock=clock,
            limiter=FixedWindowRateLimiter(clock=clock, limit=limit),
        ),
    )
    router = Router(auth=auth, allowed_origins={ORIGIN}, max_body=max_body)
    return Runtime(
        router=router,
        service=service,
        session_service=session_service,
        oauth_states=oauth_states,
        oauth_state_store=oauth_state_store,
        provider=provider,
        apple=apple,
        apple_transport=apple_transport,
        users=users,
        credentials=credentials,
        sessions=session_store,
        oauth_accounts=oauth_accounts,
        tokens=token_store,
        mailer=mailer,
    )


def post(
    path: str,
    payload: Mapping[str, object] | None = None,
    cookie: str | None = None,
    origin: str | None = ORIGIN,
    body: bytes | None = None,
) -> Request:
    headers: dict[str, str] = {}
    if origin is not None:
        headers["Origin"] = origin
    if cookie is not None:
        headers["Cookie"] = f"{COOKIE_NAME}={cookie}"
    encoded = body if body is not None else json.dumps(payload or {}).encode()
    return Request(method="POST", path=path, headers=headers, body=encoded)


def get(
    path: str,
    cookie: str | None = None,
    query: Mapping[str, str] | None = None,
    verifier: str | None = None,
) -> Request:
    pairs = []
    if cookie is not None:
        pairs.append(f"{COOKIE_NAME}={cookie}")
    if verifier is not None:
        pairs.append(f"nexy_auth.code_verifier={verifier}")
    headers = {"Cookie": "; ".join(pairs)} if pairs else {}
    return Request(method="GET", path=path, headers=headers, query=query or {})


def body(response: Response) -> dict[str, object]:
    return json.loads(response.body)


def cookie_of(response: Response) -> str:
    header = response.header("set-cookie") or ""
    return header.split(";")[0].split("=", 1)[1]


def sign_up(runtime: Runtime) -> str:
    response = runtime.router.handle(post("/sign-up/email", SIGN_UP))
    return cookie_of(response)


def test_sign_up_returns_the_user_and_a_working_cookie() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(post("/sign-up/email", SIGN_UP))

    assert response.status == 200
    assert body(response)["user"] == {
        "id": next(iter(runtime.users.users)),
        "name": "Ada",
        "email": "ada@example.com",
        "emailVerified": False,
        "image": None,
    }
    assert runtime.router.handle(get("/get-session", cookie=cookie_of(response))).status == 200


def test_sign_up_refuses_a_taken_email() -> None:
    runtime = make_runtime()
    runtime.router.handle(post("/sign-up/email", SIGN_UP))

    response = runtime.router.handle(post("/sign-up/email", SIGN_UP))

    assert response.status == 422
    assert body(response)["code"] == "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL"


def test_sign_in_returns_a_cookie() -> None:
    runtime = make_runtime()
    sign_up(runtime)

    response = runtime.router.handle(
        post("/sign-in/email", {"email": "ada@example.com", "password": PASSWORD})
    )

    assert response.status == 200
    assert cookie_of(response)


def test_sign_in_refuses_a_wrong_password() -> None:
    runtime = make_runtime()
    sign_up(runtime)

    response = runtime.router.handle(
        post("/sign-in/email", {"email": "ada@example.com", "password": "another password"})
    )

    assert response.status == 401
    assert body(response)["code"] == "INVALID_EMAIL_OR_PASSWORD"


def test_sign_in_refuses_after_the_limit() -> None:
    runtime = make_runtime(limit=1)
    sign_up(runtime)
    wrong = {"email": "ada@example.com", "password": "another password"}
    runtime.router.handle(post("/sign-in/email", wrong))

    response = runtime.router.handle(post("/sign-in/email", wrong))

    assert response.status == 429
    assert body(response)["code"] == "TOO_MANY_REQUESTS"


def test_sign_out_clears_the_cookie_and_revokes_the_session() -> None:
    runtime = make_runtime()
    token = sign_up(runtime)

    response = runtime.router.handle(post("/sign-out", {}, cookie=token))

    assert response.status == 200
    assert "Max-Age=0" in (response.header("set-cookie") or "")
    assert runtime.router.handle(get("/get-session", cookie=token)).status == 401


def test_sign_out_without_a_cookie_still_answers() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(post("/sign-out", {}))

    assert response.status == 200


def test_get_session_returns_the_user_and_the_session() -> None:
    runtime = make_runtime()
    token = sign_up(runtime)

    response = runtime.router.handle(get("/get-session", cookie=token))

    assert response.status == 200
    assert body(response)["user"]["email"] == "ada@example.com"
    assert body(response)["session"]["expiresAt"]


def test_get_session_refuses_without_a_cookie() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(get("/get-session"))

    assert response.status == 401
    assert body(response)["code"] == "INVALID_TOKEN"


def test_get_session_refuses_when_the_user_is_gone() -> None:
    runtime = make_runtime()
    issued = runtime.session_service.start("ghost")

    response = runtime.router.handle(get("/get-session", cookie=issued.token))

    assert response.status == 400
    assert body(response)["code"] == "USER_NOT_FOUND"


def test_list_sessions_returns_the_active_ones() -> None:
    runtime = make_runtime()
    token = sign_up(runtime)

    response = runtime.router.handle(get("/list-sessions", cookie=token))

    assert response.status == 200
    assert len(body(response)["sessions"]) == 1


def test_send_verification_email_mails_a_token() -> None:
    runtime = make_runtime()
    sign_up(runtime)

    response = runtime.router.handle(post("/send-verification-email", {"email": "ada@example.com"}))

    assert response.status == 200
    assert len(runtime.mailer.verifications) == 1


def test_send_verification_email_refuses_an_unknown_email() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(
        post("/send-verification-email", {"email": "nobody@example.com"})
    )

    assert response.status == 400
    assert body(response)["code"] == "USER_NOT_FOUND"


def test_verify_email_marks_the_user() -> None:
    runtime = make_runtime()
    sign_up(runtime)
    runtime.router.handle(post("/send-verification-email", {"email": "ada@example.com"}))
    token = runtime.mailer.verifications[0][1]

    response = runtime.router.handle(get("/verify-email", query={"token": token}))

    assert response.status == 200
    assert body(response) == {"emailVerified": True}
    assert runtime.users.find_by_email("ada@example.com").email_verified is True


def test_verify_email_refuses_without_a_token() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(get("/verify-email"))

    assert response.status == 400
    assert body(response)["code"] == "MISSING_FIELD"


def test_request_password_reset_is_silent_for_an_unknown_email() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(
        post("/request-password-reset", {"email": "nobody@example.com"})
    )

    assert response.status == 200
    assert runtime.mailer.resets == []


def test_reset_password_changes_the_password() -> None:
    runtime = make_runtime()
    sign_up(runtime)
    runtime.router.handle(post("/request-password-reset", {"email": "ada@example.com"}))
    token = runtime.mailer.resets[0][1]

    response = runtime.router.handle(
        post("/reset-password", {"newPassword": NEW_PASSWORD, "token": token})
    )

    assert response.status == 200
    old = runtime.router.handle(
        post("/sign-in/email", {"email": "ada@example.com", "password": PASSWORD})
    )
    new = runtime.router.handle(
        post("/sign-in/email", {"email": "ada@example.com", "password": NEW_PASSWORD})
    )
    assert old.status == 401
    assert new.status == 200


def test_a_missing_json_field_is_refused() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(post("/sign-in/email", {"email": "ada@example.com"}))

    assert response.status == 400
    assert body(response)["code"] == "MISSING_FIELD"


def test_an_unknown_route_is_not_found() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(post("/nope", {}))

    assert response.status == 404
    assert body(response)["code"] == "NOT_FOUND"


def test_a_missing_origin_is_refused() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(post("/sign-up/email", SIGN_UP, origin=None))

    assert response.status == 403
    assert body(response)["code"] == "MISSING_OR_NULL_ORIGIN"


def test_a_body_over_the_limit_is_refused() -> None:
    runtime = make_runtime(max_body=10)

    response = runtime.router.handle(post("/sign-up/email", SIGN_UP))

    assert response.status == 413
    assert body(response)["code"] == "BODY_TOO_LARGE"


def test_a_body_that_is_not_json_is_refused() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(post("/sign-up/email", body=b"not json"))

    assert response.status == 400
    assert body(response)["code"] == "INVALID_BODY"


def test_change_password_switches_the_password_and_revokes_other_sessions() -> None:
    runtime = make_runtime()
    token = sign_up(runtime)
    other = runtime.service.sign_in("ada@example.com", PASSWORD)

    response = runtime.router.handle(
        post(
            "/change-password",
            {"currentPassword": PASSWORD, "newPassword": NEW_PASSWORD},
            cookie=token,
        )
    )

    assert response.status == 200
    assert runtime.router.handle(get("/get-session", cookie=token)).status == 200
    assert runtime.router.handle(get("/get-session", cookie=other.token)).status == 401
    signed_in = runtime.router.handle(
        post("/sign-in/email", {"email": "ada@example.com", "password": NEW_PASSWORD})
    )
    assert signed_in.status == 200


def test_change_password_requires_a_session() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(
        post("/change-password", {"currentPassword": PASSWORD, "newPassword": NEW_PASSWORD})
    )

    assert response.status == 401


def test_revoke_session_removes_a_listed_session() -> None:
    runtime = make_runtime()
    token = sign_up(runtime)
    other = runtime.service.sign_in("ada@example.com", PASSWORD)

    response = runtime.router.handle(
        post("/revoke-session", {"sessionId": other.session.id}, cookie=token)
    )

    assert response.status == 200
    assert runtime.router.handle(get("/get-session", cookie=other.token)).status == 401


def test_revoke_session_refuses_another_user_s_session() -> None:
    runtime = make_runtime()
    token = sign_up(runtime)
    stranger = runtime.session_service.start("stranger")

    response = runtime.router.handle(
        post("/revoke-session", {"sessionId": stranger.session.id}, cookie=token)
    )

    assert response.status == 401
    assert stranger.session.id in runtime.sessions.sessions


def test_oauth_callback_signs_in_after_checking_the_state() -> None:
    runtime = make_runtime()
    state = runtime.oauth_states.issue("github")

    response = runtime.router.handle(
        get(
            "/callback/github",
            query={"code": "code-1", "state": state},
            verifier="verifier-1",
        )
    )

    assert response.status == 200
    assert cookie_of(response)
    assert runtime.provider.exchanges == [("code-1", "verifier-1")]
    assert len(runtime.oauth_accounts.accounts) == 1
    assert any("nexy_auth.code_verifier=; " in value for _, value in response.headers)


def test_oauth_callback_refuses_an_unknown_provider() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(get("/callback/unknown"))

    assert response.status == 404
    assert body(response)["code"] == "PROVIDER_NOT_FOUND"


def test_oauth_callback_refuses_a_missing_code() -> None:
    runtime = make_runtime()
    state = runtime.oauth_states.issue("github")

    response = runtime.router.handle(
        get("/callback/github", query={"state": state}, verifier="verifier-1")
    )

    assert response.status == 400
    assert body(response)["code"] == "MISSING_FIELD"


def test_oauth_callback_refuses_a_bad_state() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(
        get("/callback/github", query={"code": "code-1", "state": "bad"}, verifier="v")
    )

    assert response.status == 400
    assert body(response)["code"] == "INVALID_TOKEN"


def test_oauth_callback_refuses_a_replayed_state() -> None:
    runtime = make_runtime()
    state = runtime.oauth_states.issue("github")
    request = get("/callback/github", query={"code": "code-1", "state": state}, verifier="v")
    runtime.router.handle(request)

    response = runtime.router.handle(request)

    assert response.status == 400


def test_oauth_callback_refuses_a_missing_verifier() -> None:
    runtime = make_runtime()
    state = runtime.oauth_states.issue("github")

    response = runtime.router.handle(
        get("/callback/github", query={"code": "code-1", "state": state})
    )

    assert response.status == 400
    assert body(response)["code"] == "MISSING_FIELD"


def test_oauth_callback_refuses_a_missing_state() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(
        get("/callback/github", query={"code": "code-1"}, verifier="verifier-1")
    )

    assert response.status == 400
    assert body(response)["code"] == "MISSING_FIELD"


def test_route_matching_needs_the_method_the_segments_and_the_literals() -> None:
    runtime = make_runtime()

    # POST is routed (Apple's form_post), so a bare POST reaches the callback
    # handler and fails validation instead of missing the route entirely.
    assert runtime.router.handle(post("/callback/github", {})).status == 400
    assert runtime.router.handle(get("/callback")).status == 404
    assert runtime.router.handle(get("/nope/github")).status == 404


def test_oauth_callback_accepts_apples_form_post_without_an_origin() -> None:
    runtime = make_runtime()
    state = runtime.oauth_states.issue("apple")
    body = urlencode({"code": "code-1", "state": state}).encode()
    request = Request(
        method="POST",
        path="/callback/apple",
        headers={"Cookie": "nexy_auth.code_verifier=verifier-1"},
        body=body,
    )

    response = runtime.router.handle(request)

    assert response.status == 200
    assert cookie_of(response)
    assert runtime.apple_transport.posts[0][1]["code"] == "code-1"


def test_send_verification_otp_mails_a_code() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(
        post("/email-otp/send-verification-otp", {"email": "ada@example.com"})
    )

    assert response.status == 200
    assert len(runtime.mailer.codes) == 1


def test_sign_in_email_otp_signs_in_with_the_mailed_code() -> None:
    runtime = make_runtime()
    runtime.router.handle(post("/email-otp/send-verification-otp", {"email": "ada@example.com"}))
    otp = runtime.mailer.codes[0][1]

    response = runtime.router.handle(
        post("/sign-in/email-otp", {"email": "ada@example.com", "otp": otp})
    )

    assert response.status == 200
    assert runtime.router.handle(get("/get-session", cookie=cookie_of(response))).status == 200


def test_sign_in_email_otp_refuses_a_wrong_code() -> None:
    runtime = make_runtime()
    runtime.router.handle(post("/email-otp/send-verification-otp", {"email": "ada@example.com"}))
    otp = runtime.mailer.codes[0][1]
    wrong = "000000" if otp != "000000" else "111111"

    response = runtime.router.handle(
        post("/sign-in/email-otp", {"email": "ada@example.com", "otp": wrong})
    )

    assert response.status == 400
    assert body(response)["code"] == "INVALID_OTP"


def test_sign_in_email_otp_refuses_a_missing_otp() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(post("/sign-in/email-otp", {"email": "ada@example.com"}))

    assert response.status == 400
    assert body(response)["code"] == "MISSING_FIELD"


def verifier_of(response: Response) -> str:
    header = response.header("set-cookie") or ""
    return header.split(";")[0].split("=", 1)[1]


def test_sign_in_social_answers_the_provider_url_and_sets_the_verifier() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(post("/sign-in/social", {"provider": "github"}))

    assert response.status == 200
    query = parse_qs(urlparse(body(response)["url"]).query)
    assert query["state"]
    assert query["code_challenge"] == [code_challenge(verifier_of(response))]
    assert "HttpOnly" in (response.header("set-cookie") or "")
    assert len(runtime.oauth_state_store.states) == 1


def test_sign_in_social_roundtrip_signs_in_at_the_callback() -> None:
    runtime = make_runtime()
    started = runtime.router.handle(post("/sign-in/social", {"provider": "github"}))
    state = parse_qs(urlparse(body(started)["url"]).query)["state"][0]

    response = runtime.router.handle(
        get(
            "/callback/github",
            query={"code": "code-1", "state": state},
            verifier=verifier_of(started),
        )
    )

    assert response.status == 200
    assert runtime.provider.exchanges == [("code-1", verifier_of(started))]


def test_sign_in_social_refuses_an_unknown_provider_without_a_state() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(post("/sign-in/social", {"provider": "unknown"}))

    assert response.status == 404
    assert body(response)["code"] == "PROVIDER_NOT_FOUND"
    assert runtime.oauth_state_store.states == {}


def test_sign_in_social_refuses_a_missing_provider() -> None:
    runtime = make_runtime()

    response = runtime.router.handle(post("/sign-in/social", {}))

    assert response.status == 400
    assert body(response)["code"] == "MISSING_FIELD"
