# What is the HTTP contract?

The HTTP contract is the JSON surface for clients outside a Nexy app. A Nexy app keeps the
native path: the typed server dependency, the route guard and the client hooks. The adapters for
React, Vue, Svelte, Solid and Preact stay thin, and native mobile clients are decided in issue 7.

The first version is implemented in `src/server/nexy_auth/router.py` and `endpoints.py`. The paths
keep better-auth's route names so an existing client keeps its URLs. The shapes below are the
contract, and a change to one is a breaking change.

## Common rules

- The host application mounts the router under its own prefix, for example `/api/auth`.
- POST bodies are JSON objects. A body that is not a JSON object is refused with
  `400 INVALID_BODY`.
- The body limit is 1 MiB by default and is configurable. A larger body is refused with
  `413 BODY_TOO_LARGE` before parsing.
- Every POST must carry an `Origin` header equal to a configured origin. A missing or `null`
  origin is `403 MISSING_OR_NULL_ORIGIN`; a foreign one is `403 INVALID_ORIGIN`. GET is exempt,
  and so is the provider callback below: a provider redirects or posts back cross-origin, and
  the single-use state is its CSRF defence.
- The session lives in the `nexy_auth.session_token` cookie: `HttpOnly`, `SameSite=Lax`,
  `Path=/`, `Secure` outside local HTTP. The token never appears in a response body, and the
  database stores only its SHA-256 digest.
- An error answers `{"code": "MACHINE_NAME", "message": "MACHINE_NAME"}` with the matching HTTP
  status. The code is the stable part; a client switches on it, never on the message.
- Sign-in is rate limited per client address, or per email when the adapter has no address.
  Over the limit it answers `429 TOO_MANY_REQUESTS`.

## Endpoints

| Method | Path | Input | Success | Cookie | Refusals |
|---|---|---|---|---|---|
| POST | `/sign-up/email` | `{name, email, password}` | `{user, session}` | set | 400 `INVALID_EMAIL`, `PASSWORD_TOO_SHORT`, `PASSWORD_TOO_LONG`, `MISSING_FIELD`; 422 `USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL` |
| POST | `/sign-in/email` | `{email, password}` | `{user, session}` | set | 401 `INVALID_EMAIL_OR_PASSWORD`; 429 `TOO_MANY_REQUESTS` |
| POST | `/sign-out` | none | `{}` | cleared | none, it is idempotent |
| GET | `/get-session` | cookie | `{user, session}` | none | 401 `INVALID_TOKEN`, `SESSION_EXPIRED`; 400 `USER_NOT_FOUND` |
| GET | `/list-sessions` | cookie | `{sessions: [session, ...]}` | none | 401 `INVALID_TOKEN`, `SESSION_EXPIRED` |
| POST | `/send-verification-email` | `{email}` | `{}` | none | 400 `USER_NOT_FOUND`, `EMAIL_ALREADY_VERIFIED` |
| GET | `/verify-email?token=` | query token | `{emailVerified: true}` | none | 400 `MISSING_FIELD`, `INVALID_TOKEN`, `TOKEN_EXPIRED` |
| POST | `/request-password-reset` | `{email}` | `{}` always | none | none, an unknown address is silent |
| POST | `/reset-password` | `{newPassword, token}` | `{}` | none | 400 `PASSWORD_TOO_SHORT`, `PASSWORD_TOO_LONG`, `INVALID_TOKEN`, `TOKEN_EXPIRED` |
| POST | `/change-password` | `{currentPassword, newPassword}` | `{}` | kept | 400 `PASSWORD_TOO_SHORT`, `PASSWORD_TOO_LONG`, `MISSING_FIELD`; 401 `INVALID_TOKEN`, `INVALID_EMAIL_OR_PASSWORD` |
| POST | `/revoke-session` | `{sessionId}` | `{}` | none | 401 `INVALID_TOKEN` |
| POST | `/sign-in/social` | `{provider}` | `{url}` | PKCE set | 400 `MISSING_FIELD`; 404 `PROVIDER_NOT_FOUND` |
| POST | `/email-otp/send-verification-otp` | `{email}` | `{}` | none | 400 `INVALID_EMAIL`; 429 `TOO_MANY_REQUESTS` |
| POST | `/sign-in/email-otp` | `{email, otp}` | `{user, session}` | set | 400 `MISSING_FIELD`, `INVALID_OTP`; 429 `TOO_MANY_ATTEMPTS`; 400 `OTP_EXPIRED` |
| GET or POST | `/callback/{provider}` | query or form `{code, state}` and PKCE cookie | `{user, session}` | set, PKCE cleared | 400 `MISSING_FIELD`, `INVALID_TOKEN`, `TOKEN_EXPIRED`; 403 `EMAIL_NOT_VERIFIED`; 404 `PROVIDER_NOT_FOUND`; 502 `FAILED_TO_GET_USER_INFO` |

`/change-password` needs a session cookie. It keeps the session that asked and revokes
every other session of the user. `/revoke-session` accepts only an id from
`/list-sessions` of the same user: another user's id answers `401 INVALID_TOKEN` and removes
nothing. better-auth revokes by token instead of id; this contract never exposes a token, so the
id is the handle a client can use.

The OAuth callback is a GET for redirect providers, and a form POST for Apple, whose
`response_mode=form_post` posts the code back cross-origin. The body limit applies either way;
the Origin check does not, because the spent state is the defence. The `state` value is verified
against the stored digest and spent before the code is exchanged, which makes a replayed callback
fail. The PKCE verifier travels in the `nexy_auth.code_verifier` cookie: `HttpOnly`,
`SameSite=Lax`, cleared on the answer. To start a flow, a client POSTs `/sign-in/social` with a provider name;
the answer carries the provider's authorization URL in `url` and sets that cookie for the state
lifetime, and the client redirects the browser to `url`. An unknown provider answers
`404 PROVIDER_NOT_FOUND` and stores no state.

A passwordless sign-in starts with `/email-otp/send-verification-otp`, which mails a six-digit
code valid for five minutes. The user then posts `/sign-in/email-otp` with the code; on success
the email is marked verified and a session cookie is set. The code is stored only as an
Argon2id hash, allows three wrong attempts before it is invalidated, and expires after five
minutes. An unknown address is not rejected (no enumeration), but the rate limit applies.

Every POST can also answer `403` for the origin, `413` for the body size and `400 INVALID_BODY`
for a malformed body. An unknown route answers `404 NOT_FOUND`.

## Shapes

```json
user: {
  "id": "string",
  "name": "string",
  "email": "string",
  "emailVerified": false,
  "image": null
}
```

```json
session: {
  "id": "string",
  "expiresAt": "2026-01-08T12:00:00+00:00",
  "createdAt": "2026-01-01T12:00:00+00:00",
  "lastUsedAt": "2026-01-01T12:00:00+00:00",
  "ipAddress": null,
  "userAgent": null
}
```

The field names follow better-auth's camelCase. The token is deliberately absent from the shape:
a browser client uses the cookie, and a body token would defeat `HttpOnly`.

## Threat model

- **CSRF**: the Origin check on every POST, plus `SameSite=Lax`. GET never changes state. A
  non-browser client must send the Origin header of its configured origin.
- **Cookie flags**: `HttpOnly` blocks script theft, `Secure` blocks plaintext transport, and
  `Path=/` without `Domain` keeps the cookie on one host.
- **Session fixation**: sign-in always creates a new random token, and rotation replaces it on a
  privileged action.
- **Token replay**: session tokens are stored as a digest, and one-time tokens are single use,
  bound to one purpose and expired after one hour.
- **Enumeration**: sign-in and password reset answer the same whether the address exists, and
  sign-in checks a dummy hash so the answer time does not tell either.
- **Brute force**: the sign-in rate limit and the Argon2id work factors.
- **Body exhaustion**: the bounded stream read before parsing, the body limit and the rate limit.
- **Open redirect**: the contract never redirects. A client builds its own links from the mailed
  token, so a hostile `callbackURL` has nothing to redirect.

## What is not covered yet

- Second-factor challenge (TOTP, backup codes). Their interfaces are listed in issue 4
  and will extend this page. The five provider adapters of issue 3 all ship: GitHub,
  Google over discovery, Microsoft over Entra ID, Discord, and Apple. An Apple identity
  carries no name, because Apple sends the name only in the first form_post payload, which
  is not part of the ID token.
- CSRF tokens for clients that cannot send an Origin header.
- Trusted proxy handling: the adapter sets the client address from the transport, never from a
  forwarded header without a configured proxy.
