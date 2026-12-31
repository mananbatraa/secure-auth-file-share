# Secure Auth & File Share

[![CI](https://github.com/mananbatraa/secure-auth-file-share/actions/workflows/ci.yml/badge.svg)](https://github.com/mananbatraa/secure-auth-file-share/actions/workflows/ci.yml)

A FastAPI backend with production-style authentication and file sharing:

- **JWT access tokens** (short-lived) plus **opaque refresh tokens with rotation and reuse detection**. Replaying a rotated refresh token revokes the whole session family.
- **Instant revocation**: "log out everywhere", password changes, role changes and deactivation invalidate outstanding access tokens immediately, without a token blocklist.
- **Device (session) management**: list your signed-in devices (first sign-in, last refresh, IP, user agent, which one is "this device"), sign one out, or sign out everywhere else. Access tokens carry their session id, so ending a session (or logging out, or a detected refresh-token replay) kills that session's access tokens at once, not 15 minutes later. Admins can see and end a user's sessions too.
- **New sign-in emails**: when a browser that hasn't been seen on the account signs in (password, OAuth, 2FA or passkey), the owner is told which browser, from where and when. Devices are recognised by a random cookie, not by a forgeable user agent or IP.
- **OAuth login** with GitHub and Google (authorization code + `state` + PKCE), linking accounts by *verified* email only. Each sign-in is **tied to the browser that started it** (no login CSRF), and a frontend gets its tokens through a **one-time code bound to its own PKCE challenge**, never in a URL.
- **Email verification** for password sign-ups: signed, expiring links bound to the address; unverified accounts can sign in and read what is shared with them but can't upload or share. Signing in with OAuth over an unverified squatted account strips its password and sessions (pre-account-takeover defense).
- **Password reset by email** that doesn't reveal which addresses have accounts, with single-use links bound to the current password and a sign-out everywhere on success.
- **Browser sessions without exposing the refresh token**: opt in to an HttpOnly, SameSite=Strict refresh cookie, protected by a signed double-submit CSRF token.
- **Two-factor authentication (TOTP, RFC 6238)** for password and OAuth sign-ins: authenticator-app enrolment, single-use codes (replays and concurrent reuse are refused), hashed one-time recovery codes, per-account guess throttling, seeds encrypted at rest with AES-GCM, and an audited admin reset.
- **Passkeys (WebAuthn)** for passwordless, phishing-resistant sign-in: discoverable credentials with required user verification, single-use challenges, origin and RP-id checks, cloned-authenticator detection through the signature counter, and self-service rename/remove. A passkey (or a plain security key) can also **answer the 2FA step after a password or OAuth sign-in**, in place of a TOTP code. Tested end to end against a software authenticator that signs real ES256 assertions.
- **RBAC** (`admin`, `member`, `guest`) mapped to explicit permissions.
- **Rate-limited login**: Redis sliding-window limits per account and per IP, run atomically in one Lua script.
- **File sharing on S3/MinIO**: uploads are hashed and size-capped, downloads go through **short-lived presigned URLs**, per-file **viewer/editor grants** (optionally expiring), and anonymous **share links** with an expiry and an optional download cap that holds under concurrency.
- **Direct-to-S3 uploads** for large files: a presigned POST pinned to the key, exact size, content type and SHA-256, followed by a confirm step that re-verifies the stored object and deletes anything that doesn't match.
- **Append-only audit log** of every security-relevant event (logins with failure reason, throttling, token reuse, admin changes, grants, share-link use), enforced by a Postgres trigger and queryable by admins.
- **Background cleanup worker** that removes expired upload intents (and the objects they left in S3), expired refresh tokens, grants and dead share links in small `SKIP LOCKED` batches.
- Postgres via async SQLAlchemy 2, **Alembic** migrations, Docker Compose stack, CI on GitHub Actions, **497 tests at 99% coverage**, `ruff` + strict `mypy`.
- **Load-tested security limits**: a k6 run in CI fires 200 concurrent redemptions at a 25-download link and 150 concurrent guesses at one account, and fails unless exactly 25 downloads and exactly 5 password checks get through ([results](#load-test)).

## Architecture

```mermaid
flowchart LR
    C[Client / SPA] -->|Bearer JWT| API[FastAPI app]
    C -->|presigned GET / POST| S3[(S3 / MinIO)]
    B[Anyone with a link] -->|GET /s/token| API
    API -->|307 to presigned URL| B
    API --> PG[(Postgres<br/>users, refresh_tokens, files,<br/>grants, links, upload_intents,<br/>audit_events)]
    API --> R[(Redis<br/>rate limits, OAuth state<br/>and one-time codes)]
    API -->|upload / delete| S3
    API -->|code exchange| OP[GitHub / Google OAuth]
    API -->|verification links| M[SMTP / Mailpit]
    W[cleanup worker] -->|batched deletes| PG
    W -->|orphaned objects| S3
```

File bytes never stream back through the API. The API authorizes the request, then hands the client a presigned URL that is valid for seconds or minutes. Large uploads can skip the API too (see below).

```
app/
  core/       config (env vars), security (Argon2id, JWT), RBAC, domain errors
  models/     SQLAlchemy models: User, OAuthAccount, RefreshToken, KnownDevice, StoredFile, FilePermission,
              ShareLink, UploadIntent, AuditEvent, RecoveryCode
  services/   auth (rotation), oauth, files (permissions, links, direct uploads), storage (S3),
              rate_limit (Lua), audit, cleanup (expiry sweeps), email_verification, mailer,
              password_reset, mfa (TOTP, recovery codes), devices (new sign-in emails)
  api/        routes + dependencies (current user, permission checks)
  resources.py  process-wide pools/clients, built in the app lifespan
  cleanup.py    `python -m app.cleanup` worker entry point
alembic/      migrations
tests/        unit + API tests (real Postgres, fakeredis/real Redis, moto S3 server)
loadtest/     k6 script + runner: security limits under concurrency, session latency
```

### Refresh-token rotation and reuse detection

```mermaid
sequenceDiagram
    participant U as Legit client
    participant A as Attacker
    participant S as API
    U->>S: POST /auth/refresh (RT1)
    S-->>U: AT2 + RT2  (RT1 marked used, same family)
    A->>S: POST /auth/refresh (stolen RT1)
    S->>S: RT1 already used, so revoke the whole family
    S-->>A: 401 refresh_token_reused
    U->>S: POST /auth/refresh (RT2)
    S-->>U: 401 (family revoked, user must log in again)
```

The token row is read with `SELECT … FOR UPDATE`, so two simultaneous refreshes with the same token serialize: exactly one wins, and the other is treated as a replay.

### Sessions and devices

A *session* is one refresh-token family: it starts at sign-in (password, OAuth, 2FA or passkey) and keeps its id through every rotation. Every access token names its session in a `sid` claim, and the auth dependency checks, in the same query that loads the user, that the session still has an unrevoked token:

```sql
SELECT users.*, EXISTS (SELECT 1 FROM refresh_tokens
                        WHERE family_id = :sid AND user_id = :sub AND revoked_at IS NULL)
FROM users WHERE id = :sub
```

So revoking a family is enough to end a session everywhere, with no Redis blocklist and no extra round trip:

- `DELETE /auth/sessions/{id}` signs one device out (a lost phone, a sign-in you don't recognise). Its access token gets `401` on the very next request.
- `POST /auth/sessions/revoke-others` keeps this device and ends the rest.
- `POST /auth/logout` and refresh-token **reuse detection** now also end the session's access tokens. Before, a thief who rotated a stolen refresh token kept a working access token until it expired even after the replay was caught; now the replay ends it (there is a test for exactly that).
- Admins: `GET /admin/users/{id}/sessions` and `DELETE /admin/users/{id}/sessions/{sid}` for incident response, audited as `auth.session_revoked` with `by_admin: true`.

`GET /auth/sessions` lists live sessions (newest token unused, unrevoked, unexpired), most recently refreshed first, with when it signed in, its last refresh, the IP and user agent of that refresh, and `current: true` on the one the request came from. Session ids are scoped to their owner: someone else's id is a `404`, as is one that doesn't exist. Access tokens minted before `sid` existed are still accepted until they expire (minutes); `logout-all` still ends them through `token_version`.

### New sign-in emails

Sessions let someone *look for* a strange device; this tells them there is one. Every completed sign-in goes through one step (`app/api/sign_in.py`) that checks a per-account `__Host-safs_device_*` cookie against `known_devices` (only the token's hash is stored). No match means a new device: it is remembered, audited as `auth.new_device` and, after the response, emailed to the owner.

- **Recognised by a secret, not by looks.** Whoever stole a password can copy a user agent and share a network, so matching on those would stay silent exactly when it matters. The cookie grants nothing: it is only read after a sign-in succeeded.
- **Tokens are never adopted.** An unrecognised cookie is replaced with a fresh one, so planting a token you know in someone's browser doesn't make you a known device.
- **Ending a session you don't recognise forgets its device**, so if it gets back in you hear about it again. "Log out everywhere", a password change or a reset forgets all of them. An ordinary logout doesn't.
- **The mail can't be written by the attacker.** The user agent is reduced to names from a fixed list ("Firefox on Windows") and the IP is quoted only if it parses as one. There is no link either, so the mail doesn't teach people to click links in security warnings.
- **No mail to strangers.** Unverified addresses get none, and their devices aren't remembered. The first device of an account created within the last hour is taken as its owner's. At most `NEW_DEVICE_EMAIL_LIMIT` (5) mails go out per account and hour; the audit log still gets every one.

Clients that don't keep cookies look new each time. A script that signs in with a password should hold on to its cookie jar or its refresh token, or the deployment can set `NEW_DEVICE_EMAILS=false`. A browser app on another origin has to call the sign-in endpoints with `credentials: "include"`.

### Direct-to-S3 uploads

```mermaid
sequenceDiagram
    participant C as Client
    participant S as API
    participant O as S3 / MinIO
    C->>S: POST /files/uploads {filename, content_type, size_bytes, sha256?}
    S->>S: insert upload_intent (owner, key, declared size/type/hash, expiry)
    S-->>C: presigned POST (policy: this key, exact size, this type, checksum)
    C->>O: POST file bytes (never touch the API)
    C->>S: POST /files/uploads/{id}/complete
    S->>O: HEAD object (size, type, stored SHA-256)
    alt everything matches
        S->>S: intent becomes a file row (same id), audit file.uploaded
        S-->>C: 201 file
    else mismatch / expired
        S->>O: DELETE object
        S-->>C: 422 / 410, audit file.upload_rejected
    end
```

S3 enforces the POST policy, but the confirm step does not rely on it: it compares the stored object with what was declared, using S3's stored full-object SHA-256 when there is one and otherwise streaming the object to hash it. Intents are single-use, owner-scoped (another user gets `404`) and expire with the policy.

### Audit log

Every security-relevant action writes an `audit_events` row with the actor, target, outcome, client IP, user agent and request ID. Success events are staged in the same transaction as the action, so an action and its audit row commit or roll back together; failures (bad password, throttled login, rejected share link) are written on their own because the action itself never commits. A trigger rejects `UPDATE` and `DELETE` on the table, and `actor_id` has no foreign key, so the trail survives user deletion.

```bash
# Failed logins in the last hour, newest first; follow next_before_id to page
curl -s "$API/admin/audit?action=auth.login&outcome=failure&since=2026-11-20T10:00:00Z" \
  -H "authorization: Bearer $ADMIN_AT"
```

### Email verification

Registration mails a link to `EMAIL_VERIFICATION_URL` (your frontend) carrying a token; the frontend POSTs it to `/auth/verify-email`. Until then the account can sign in, see what others shared with it and download, but uploads, grants and share links return `403 email_not_verified` (`REQUIRE_VERIFIED_EMAIL=false` turns this off). `/auth/verify-email/resend` sends a new link, at most `EMAIL_VERIFICATION_RESEND_LIMIT` per hour per account. A mail outage never fails sign-up; the user can resend later.

The token is a JWT with its own audience (it can't be used as an access token, nor an access token as it), a 24 h expiry, the user id and a SHA-256 fingerprint of the address. Changing the address kills outstanding links, and the token never contains the address itself. No table is needed because verifying is idempotent.

OAuth sign-ins count as verified, since accounts are only linked on a provider-verified email. That opens one trap: someone registers the victim's address with a password and waits for the victim to sign in with Google, after which both would share the account. So when OAuth links to an account whose email was never verified, the unproven password is removed and its sessions and access tokens are revoked (audited as `auth.unverified_password_removed`).

### Password reset

`POST /auth/password-reset/request {"email": ...}` always answers `202 {"status": "accepted"}`. If the account exists and is active it gets a link to `PASSWORD_RESET_URL` (your frontend), which POSTs the token and the new password to `/auth/password-reset/confirm`. Three things keep the endpoint from becoming an account oracle: the response is identical, the mail is sent as a background task *after* the response so timing is identical too, and the throttle (`PASSWORD_RESET_MAX_PER_EMAIL` per address, `PASSWORD_RESET_MAX_PER_IP` per IP, per hour) is keyed on the address whether or not it exists.

The token is a 30-minute JWT with its own audience, bound to the user, a fingerprint of the address and an HMAC of the **current password hash**. Setting any new password changes that hash, so:

- a link works exactly once, with no table to store used tokens;
- requesting two links and using one kills the other;
- a normal password change also kills every outstanding reset link.

Confirming locks the user row, so five concurrent confirms with one token let exactly one through (there is a test). A successful reset revokes every session and live access token, and marks the address verified, since the user just proved they read that inbox. OAuth-only accounts can use it to add a password. Requests (including for unknown addresses) and confirmations are audited.

### Browser sessions (refresh token in a cookie)

Keeping a refresh token in `localStorage` hands it to any XSS. Browser clients can instead send `X-Token-Delivery: cookie` on `/auth/login`:

```mermaid
sequenceDiagram
    participant B as Browser (SPA)
    participant S as API
    B->>S: POST /auth/login + X-Token-Delivery: cookie
    S-->>B: {access_token, csrf_token, refresh_token: null}<br/>Set-Cookie safs_refresh (HttpOnly, Secure, SameSite=Strict, Path=/auth)<br/>Set-Cookie safs_csrf (readable)
    Note over B: access token in memory only
    B->>S: POST /auth/refresh + X-CSRF-Token (cookie sent by the browser)
    S->>S: X-CSRF-Token == HMAC(key, refresh cookie)?
    S-->>B: new access token + rotated cookies and csrf_token
    B->>S: POST /auth/logout + X-CSRF-Token
    S-->>B: 204, both cookies cleared, session revoked
```

`/auth/refresh` and `/auth/logout` take the token from the JSON body if present (API clients, unchanged) and otherwise from the cookie, in which case the `X-CSRF-Token` header must equal an HMAC of that refresh token under the server key. SameSite=Strict already stops cross-site sends; the CSRF token is the second layer. Because it is derived from the refresh token, it rotates with it, needs no storage, and cannot be forged by someone who can only plant cookies (a sibling subdomain, for example), which a plain double-submit cookie would allow. Reuse detection works exactly as for body tokens. CORS is configured with credentials, so `CORS_ORIGINS` must list explicit origins; `*` is refused at startup, as is `COOKIE_SECURE=false` in production.

### OAuth from a browser app

The provider sends the *browser* back to the API's callback, but the tokens belong in the frontend. Putting them in the redirect URL would leave them in history and logs, so the page gets a one-time code instead:

```mermaid
sequenceDiagram
    participant F as Frontend page
    participant S as API
    participant P as GitHub / Google
    F->>F: random verifier + state, kept in sessionStorage
    F->>S: GET /auth/oauth/github/authorize?redirect_uri&code_challenge&state
    S-->>P: 302, plus an HttpOnly cookie tying this sign-in to this browser
    P-->>S: 302 callback?code&state (cookie comes along)
    S->>S: state unused? cookie matches? exchange code, find or link the user
    S-->>F: 302 redirect_uri?code=ONE_TIME&state
    F->>S: POST /auth/oauth/token {code, code_verifier}
    S-->>F: tokens (or cookies), or the 2FA challenge
```

- **The callback only works in the browser that started the sign-in.** `state` alone proves that *someone* started one. An attacker could approve with their own GitHub account, stop before the callback, and send a victim that link; the victim would be signed in to the attacker's account and upload files into it (login CSRF). `/authorize` therefore sets a random `__Host-` cookie (HttpOnly, SameSite=Lax) whose hash is stored with the state. A mismatch is a `400`, burns the state and is audited as `auth.oauth_failed` with `reason: browser_mismatch`. Cookies are per sign-in, so two tabs don't interfere.
- **The code is worthless on its own.** It is single use, lives 60 s (`OAUTH_HANDOFF_TTL_SECONDS`), is stored hashed, and needs the verifier that never left the page's `sessionStorage`. One wrong verifier burns it. Deactivating the account or signing out everywhere in between kills it too.
- **`redirect_uri` is matched exactly** against `OAUTH_FRONTEND_REDIRECT_URIS`, and refused before any redirect happens.
- **Failures come back to the page** as `?error=access_denied` (declined at the provider), `oauth_error` or `permission_denied` (disabled account), not as raw JSON in the user's tab. A callback that fails the state or browser check is never forwarded.

Without `redirect_uri`, the callback answers with JSON as before.

<details>
<summary>Frontend code (no library needed)</summary>

```js
const API = "http://localhost:8000";
const b64url = (bytes) =>
  btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const random = () => b64url(crypto.getRandomValues(new Uint8Array(32)));

async function signIn(provider) {
  const verifier = random(), state = random();
  sessionStorage.setItem("oauth", JSON.stringify({ verifier, state }));
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  location.href = `${API}/auth/oauth/${provider}/authorize?` + new URLSearchParams({
    redirect_uri: `${location.origin}/oauth/done`,
    code_challenge: b64url(new Uint8Array(digest)),
    code_challenge_method: "S256",
    state,
  });
}

// On /oauth/done
async function finish() {
  const params = new URLSearchParams(location.search);
  const saved = JSON.parse(sessionStorage.getItem("oauth") ?? "null");
  sessionStorage.removeItem("oauth");
  history.replaceState(null, "", location.pathname);
  if (!saved || params.get("state") !== saved.state) throw new Error("not started here");
  if (params.has("error")) throw new Error(params.get("error"));
  const res = await fetch(`${API}/auth/oauth/token`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json", "X-Token-Delivery": "cookie" },
    body: JSON.stringify({ code: params.get("code"), code_verifier: saved.verifier }),
  });
  return res.json(); // tokens, or {mfa_required, mfa_token} as from /auth/login
}
```

Set `CORS_ORIGINS` to the frontend's origin as well.

</details>

### Two-factor authentication (TOTP)

Enrolment is two calls, so a typo in the authenticator app can't lock anyone out:

1. `POST /auth/mfa/totp/setup {"password": ...}` returns a fresh seed (`secret` for manual entry, `otpauth_uri` for a QR code). It needs the password, so a stolen access token can't enrol the thief's phone, and a verified address, so whoever squatted an unverified address can't leave a factor behind for the real owner to inherit.
2. `POST /auth/mfa/totp/enable {"code": "123456"}` confirms a code from the app, turns 2FA on and returns ten recovery codes, the only time they are shown.

From then on, sign-in (password *or* OAuth) answers with a challenge instead of tokens:

```mermaid
sequenceDiagram
    participant C as Client
    participant S as API
    participant R as Redis
    participant DB as Postgres
    C->>S: POST /auth/login {email, password}
    S-->>C: {mfa_required: true, mfa_token, expires_in: 300}
    C->>S: POST /auth/mfa/verify {mfa_token, code}
    S->>DB: SELECT user FOR UPDATE (token_version still matches?)
    S->>R: per-account attempt counter (5 per 5 min)
    S->>S: code valid for step t-1, t or t+1, and step > last accepted?
    S->>R: SET mfa-challenge-used:{jti} NX
    S->>DB: store last accepted step, audit auth.login {mfa: totp}, COMMIT
    S-->>C: token pair (X-Token-Delivery: cookie works here too)
```

- **Every code works once.** The last accepted 30-second step is stored and checked under the row lock, so a code (or an older one still inside the drift window) is refused after use, and five concurrent requests with one code let exactly one through (there is a test).
- **The challenge token is not a credential.** It is a 5-minute JWT with its own audience, so it is never accepted as an access token. It is single use, carries `token_version` so "log out everywhere" or a password reset kills it, and a wrong code leaves it usable for another try.
- **Guessing is throttled per account** (`MFA_MAX_ATTEMPTS` per `MFA_WINDOW_SECONDS`), across login, enable, disable and recovery-code regeneration, and Redis being down fails closed (`503`). Five guesses per five minutes against three valid codes is about 1 in 66,000 per window.
- **Recovery codes** (`abcde-fghjk`, ~50 bits, no look-alike characters) are stored as HMACs bound to the user and consumed by one conditional `UPDATE`, so each works once. Input is normalised (case, spaces, dashes). `POST /auth/mfa/recovery-codes` with a TOTP code replaces them all.
- **Seeds are encrypted at rest** with AES-256-GCM under `MFA_ENCRYPTION_KEY` (or a key derived from `JWT_SECRET` if unset), with the user id as associated data, so a database dump alone yields no seeds and a ciphertext moved to another row fails to decrypt (and fails closed).
- **A passkey can answer the challenge instead of a code.** When the account has a passkey, the challenge lists `methods: ["passkey", "totp", "recovery_code"]`; see [Passkey as the second step](#passkey-as-the-second-step).
- **Turning it off** (`POST /auth/mfa/disable`) needs the password and a TOTP or recovery code. An admin can `POST /admin/users/{id}/mfa/reset` for someone who lost both, which also ends that user's sessions. Every step is in the audit log (`auth.mfa_*`, `admin.mfa_reset`).

### Passkeys (WebAuthn)

A passkey replaces both the password and the TOTP code: the private key never leaves the user's device, the browser only signs for the real origin (a look-alike domain gets nothing usable), and user verification (Touch ID, Windows Hello, a security-key PIN) makes it multi-factor on its own. The server side uses [`py_webauthn`](https://github.com/duo-labs/py_webauthn) for the CBOR/COSE parsing and signature checks; the ceremony state, account rules and audit trail are here.

Adding one (signed in, verified email, password if the account has one, like TOTP setup):

1. `POST /auth/passkeys/register/options {"password": ...}` returns `{ceremony_id, public_key}`. Pass `public_key` to `PublicKeyCredential.parseCreationOptionsFromJSON()` and `navigator.credentials.create()`. The user handle is the account's UUID bytes, not the email, and existing passkeys are listed in `excludeCredentials`, so one authenticator can't be registered twice.
2. `POST /auth/passkeys/register/verify {ceremony_id, credential, name?}` with the browser's `credential.toJSON()`. Stores the COSE public key, signature counter, transports, AAGUID and backup state.

Signing in needs no email at all (discoverable credentials, so nothing reveals whether an account exists):

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as API
    participant R as Redis
    participant DB as Postgres
    B->>S: POST /auth/passkeys/login/options
    S->>R: SET webauthn:auth:{ceremony_id} = challenge (EX 300)
    S-->>B: {ceremony_id, public_key: {challenge, rpId, userVerification: required}}
    B->>B: navigator.credentials.get() - user picks a passkey, Touch ID
    B->>S: POST /auth/passkeys/login/verify {ceremony_id, credential}
    S->>R: GETDEL webauthn:auth:{ceremony_id} (single use, even on failure)
    S->>DB: SELECT credential FOR UPDATE, load owner (active? user handle matches?)
    S->>S: verify origin, rpId hash, UP+UV flags, ES256/EdDSA/RS256 signature
    S->>S: counter increased? (0 stays 0 for synced passkeys)
    S->>DB: new counter, last_used_at, audit auth.login {method: passkey}, COMMIT
    S-->>B: token pair (X-Token-Delivery: cookie works here too)
```

- **A challenge answers once.** It is taken out of Redis with `GETDEL` before anything is checked, so a replayed assertion, a second try with a captured one, or five concurrent submissions of one answer get exactly one success (there is a test). Registration ceremonies are also bound to the account that started them.
- **Cloned authenticators are refused.** A hardware key's counter must strictly increase; a counter at or below the stored value is rejected and audited as `sign_count_regressed`, but only *after* the signature checks out, so a forged request can't raise the alarm. Synced passkeys that always send 0 keep working.
- **It skips the TOTP step on purpose.** Required user verification already makes it possession plus biometric/PIN, and it is phishing-resistant where TOTP is not; asking for a code after a passkey would add friction and no security.
- **Throttled per IP, not per account,** so nobody can lock a user out by hammering their passkey; Redis down means `503`. Every failure is audited with a reason (`unknown_ceremony`, `unknown_credential`, `user_handle_mismatch`, `inactive_user`, `invalid_assertion`, `sign_count_regressed`, `malformed_credential`).
- **Config is checked at startup.** `WEBAUTHN_RP_ID` must be a bare domain and every `WEBAUTHN_ORIGINS` entry must be on it (or a subdomain) and use https, except `http://localhost` for development.

#### Passkey as the second step

On an account with 2FA on, a registered passkey can answer the challenge from a password or OAuth sign-in instead of a TOTP code: one tap, and phishing-resistant where a typed code is not. It also covers hardware security keys that aren't discoverable or have no PIN.

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as API
    participant R as Redis
    participant DB as Postgres
    B->>S: POST /auth/login {email, password}
    S-->>B: {mfa_required, mfa_token, methods: [passkey, totp, recovery_code]}
    B->>S: POST /auth/mfa/passkey/options {mfa_token}
    S->>S: challenge token valid, unused, token_version matches?
    S->>R: SET webauthn:mfa:{ceremony_id} {challenge, user_id} EX 300
    S-->>B: {ceremony_id, public_key: allowCredentials = this account's keys}
    B->>B: navigator.credentials.get() - tap the key
    B->>S: POST /auth/mfa/verify {mfa_token, passkey: {ceremony_id, credential}}
    S->>DB: SELECT user FOR UPDATE
    S->>R: per-account attempt counter (shared with codes)
    S->>R: GETDEL ceremony (same account?)
    S->>DB: SELECT credential WHERE id AND user_id FOR UPDATE
    S->>S: signature, origin, RP id, counter
    S->>R: SET mfa-challenge-used:{jti} NX
    S->>DB: new counter, audit auth.login {mfa: passkey, passkey_id}, COMMIT
    S-->>B: token pair (cookie delivery works)
```

- **User verification is preferred, not required, here.** The password already was the knowledge factor, so possession of the key is the second one, the same bar as a TOTP code. The passwordless flow above still requires it, and a test shows the same un-verified assertion passing as a second step and failing as a sign-in on its own.
- **Bound to the account at every layer.** Options are only handed out for a live challenge token; the ceremony stores the account id; the credential lookup is scoped to that account, so someone who knows the victim's password can't answer with their own passkey (`passkey_unknown_credential`). Ceremonies from the passwordless flow live under a different key and don't work here.
- **Same rules as a code.** A failed assertion counts against the per-account second-factor throttle and is audited as `auth.mfa_failed` with a `passkey_*` reason; it leaves the challenge usable (for the TOTP app, say) but spends that ceremony. Asking for options has its own, looser per-account limit so it doesn't burn guesses.

The tests drive the real endpoints with a small software authenticator ([`tests/webauthn_authenticator.py`](tests/webauthn_authenticator.py)) that builds `none` attestations and signs assertions with a P-256 key, with knobs to break each check: wrong origin, wrong RP id, no user verification, wrong key, counter going backwards, foreign user handle.

### Background cleanup

`python -m app.cleanup` sweeps expired data; Compose runs it as the `cleanup` service (every `CLEANUP_INTERVAL_SECONDS`, default one hour). Use `--once` for cron or a Kubernetes CronJob (it exits non-zero if the sweep fails) and `--dry-run` to only count.

| What | Removed when |
|------|--------------|
| Upload intents + their S3 object | expired more than `CLEANUP_UPLOAD_GRACE_SECONDS` ago (default 1 h, always longer than the 5-minute completion grace) |
| Refresh tokens | expired more than `CLEANUP_RETENTION_SECONDS` ago (default 7 days) |
| File grants | past `expires_at` (they already grant nothing) |
| Share links | expired or revoked more than `CLEANUP_RETENTION_SECONDS` ago |
| Known devices | not signed in for `KNOWN_DEVICE_TTL_SECONDS` (default 180 days) |

Each sweep deletes in batches of `CLEANUP_BATCH_SIZE`, one short transaction per batch, selecting rows with `FOR UPDATE SKIP LOCKED`. Several workers can run at once, and a row that a request holds (an upload being confirmed right now) is skipped and picked up next time instead of blocking either side. Intent rows are deleted before their objects: once the row is gone nothing can complete the upload, so the object delete can't race a completion, and a failed object delete only leaves an unreferenced object. A sweep that removed anything writes one `maintenance.cleanup` audit event with the counts.

## Running it

### Docker Compose (everything)

```bash
docker compose up --build
# API + Swagger UI: http://localhost:8000/docs
# MinIO console:    http://localhost:9001  (minioadmin / minioadmin)
# Mailpit (emails): http://localhost:8025
```

The `migrate` service runs `alembic upgrade head` before the API starts. To enable OAuth, export `GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET` (callback `http://localhost:8000/auth/oauth/github/callback`) and/or the Google equivalents before `up`.

### Quick tour with curl

```bash
API=http://localhost:8000
curl -s -XPOST $API/auth/register -H 'content-type: application/json' \
  -d '{"email":"alice@example.com","password":"correct-horse-battery-staple"}'
# Open Mailpit (http://localhost:8025), copy the token from the link, then:
curl -s -XPOST $API/auth/verify-email -H 'content-type: application/json' -d '{"token":"<token>"}'
TOKENS=$(curl -s -XPOST $API/auth/login -H 'content-type: application/json' \
  -d '{"email":"alice@example.com","password":"correct-horse-battery-staple"}')
AT=$(echo $TOKENS | jq -r .access_token)

FILE=$(curl -s -XPOST $API/files -H "authorization: Bearer $AT" -F upload=@README.md)
ID=$(echo $FILE | jq -r .id)

curl -s "$API/files/$ID/download?ttl=120" -H "authorization: Bearer $AT"     # presigned URL
curl -s -XPOST $API/files/$ID/links -H "authorization: Bearer $AT" \
  -H 'content-type: application/json' -d '{"expires_in_seconds":3600,"max_downloads":3}'
```

### Local development

```bash
uv sync
docker compose up -d postgres redis minio mailpit
cp .env.example .env            # set JWT_SECRET
uv run alembic upgrade head
uv run uvicorn app.main:app_factory --factory --reload
```

### Tests and checks

```bash
docker compose up -d postgres redis
createdb -h localhost -U postgres fileshare_test   # once
uv run pytest --cov=app        # 497 tests
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

The test suite runs migrations from scratch, then exercises the API against real Postgres, a moto S3 server on a local port (so presigned URLs are really fetched over HTTP), and fakeredis. A real Redis is used too when `TEST_REDIS_URL` is reachable. Override `TEST_DATABASE_URL` if your Postgres differs.

### Load test

[`loadtest/`](loadtest/README.md) has a k6 script that checks the security limits hold under concurrency and measures the signed-in path. CI runs it on every push; any drift fails the build. On a 4-vCPU sandbox (API with 2 workers, Postgres, Redis and k6 on the same machine):

| Scenario | Result |
|---|---|
| 200 concurrent redemptions of a link capped at 25 | **25** redirects, 175 `410 Gone`, 0 errors |
| 150 concurrent wrong-password logins on one account, each from a different IP | **5** reached the password check, 145 `429` with `Retry-After` |
| 40 signed-in users for 30 s (refresh rotation + `GET /users/me`) | ~310 req/s; refresh p50 86 ms / p95 115 ms; `/users/me` p50 44 ms / p95 60 ms |

```bash
DATABASE_URL=postgresql+asyncpg://postgres:postgres@localhost:5432/fileshare_load \
REDIS_URL=redis://localhost:6379/5 loadtest/run.sh
```

## API

| Method | Path | Who | Notes |
|---|---|---|---|
| POST | `/auth/register` | anyone | password ≥ 12 chars, not containing the email name |
| POST | `/auth/verify-email` | anyone with the link | `{"token": ...}`; idempotent; `400 invalid_verification_token` if expired, forged or for an old address |
| POST | `/auth/verify-email/resend` | unverified user | `202`; `409` if already verified; `429` past the hourly cap |
| POST | `/auth/login` | anyone | rate limited per account and per IP; `429` + `Retry-After`; `X-Token-Delivery: cookie` for browser sessions; with 2FA on, returns `{mfa_required, mfa_token}` instead of tokens |
| POST | `/auth/password-reset/request` | anyone | `{"email": ...}`; always `202`; `429` past the per-address or per-IP cap |
| POST | `/auth/password-reset/confirm` | anyone with the link | `{"token", "new_password"}`; `204`, signs out everywhere; `400 invalid_reset_token` if used, expired or stale |
| POST | `/auth/refresh` | refresh token (body, or cookie + `X-CSRF-Token`) | rotates; replay → `401 refresh_token_reused`; bad CSRF → `403 csrf_failed` |
| POST | `/auth/logout` | refresh token (body, or cookie + `X-CSRF-Token`) | revokes that session (token family); clears cookies |
| POST | `/auth/logout-all` | user | revokes all sessions and live access tokens |
| GET | `/auth/sessions` | user | signed-in devices: `id`, `current`, `signed_in_at`, `last_refreshed_at`, `expires_at`, `ip_address`, `user_agent` |
| DELETE | `/auth/sessions/{id}` | owner | signs that device out now (refresh and access tokens); `404` if not yours |
| POST | `/auth/sessions/revoke-others` | user | signs out every other device; returns `{"revoked": n}` |
| POST | `/auth/change-password` | user | also logs out everywhere |
| GET | `/auth/oauth/{github,google}/authorize` | anyone | 302 to provider; optional `redirect_uri`, `code_challenge`, `code_challenge_method=S256`, `state` for a frontend; `422` if not allowed |
| GET | `/auth/oauth/{provider}/callback` | the browser that started it | 302 to the frontend with `code` or `error`; without a `redirect_uri`, returns a token pair or an MFA challenge |
| POST | `/auth/oauth/token` | frontend with a code | `{"code", "code_verifier"}`; same answers as `/auth/login`, cookie delivery included; `400 invalid_oauth_code` |
| GET | `/auth/mfa` | user | `{enabled, pending, recovery_codes_remaining, methods}` |
| POST | `/auth/mfa/totp/setup` | verified user | `{"password"}` (omit for OAuth-only accounts); returns `secret` + `otpauth_uri`; `409` if already on |
| POST | `/auth/mfa/totp/enable` | user | `{"code"}`; returns 10 recovery codes once |
| POST | `/auth/mfa/passkey/options` | anyone with a challenge | `{"mfa_token"}`; returns `{ceremony_id, public_key}` listing the account's passkeys; `409` if it has none |
| POST | `/auth/mfa/verify` | anyone with a challenge | `{"mfa_token", "code" \| "recovery_code" \| "passkey": {"ceremony_id", "credential"}}`; returns a token pair; `401 invalid_mfa_code` / `invalid_mfa_token`; `429` past the per-account cap |
| POST | `/auth/mfa/recovery-codes` | user with 2FA | `{"code"}`; replaces all recovery codes |
| POST | `/auth/mfa/disable` | user with 2FA | `{"password", "code" \| "recovery_code"}` |
| GET | `/auth/passkeys` | user | the account's passkeys (name, device type, backed up, transports, last used) |
| POST | `/auth/passkeys/register/options` | verified user | `{"password"}` (omit for OAuth-only accounts); returns `{ceremony_id, public_key}` for `navigator.credentials.create()` |
| POST | `/auth/passkeys/register/verify` | user | `{"ceremony_id", "credential", "name"?}`; `201`; `400 passkey_registration_failed`; `409` if already registered |
| PATCH/DELETE | `/auth/passkeys/{id}` | owner | rename `{"name"}` / remove |
| POST | `/auth/passkeys/login/options` | anyone | returns `{ceremony_id, public_key}` for `navigator.credentials.get()`; per-IP limit |
| POST | `/auth/passkeys/login/verify` | anyone with a passkey | `{"ceremony_id", "credential"}`; returns a token pair (cookie delivery works); `401 invalid_passkey` |
| POST | `/admin/users/{id}/mfa/reset` | admin | removes the factor and ends the user's sessions |
| GET/DELETE | `/admin/users/{id}/sessions[/{sid}]` | admin | list a user's sessions / end one |
| GET | `/users/me` | user | |
| GET/PATCH | `/admin/users[/{id}]` | admin | change role / deactivate (takes effect immediately) |
| POST/GET | `/files` | member+ / user | multipart upload (`upload` field); list `?scope=owned\|shared\|all` |
| POST | `/files/uploads` | member+ | start a direct-to-S3 upload; returns presigned POST `url` + `fields` |
| POST | `/files/uploads/{id}/complete` | uploader | verify the object and create the file |
| GET/PATCH/DELETE | `/files/{id}` | viewer / editor / owner | |
| GET | `/files/{id}/download?ttl=` | viewer | presigned URL, TTL clamped to server max |
| POST/GET/DELETE | `/files/{id}/permissions[/{user_id}]` | owner | grant `viewer`/`editor`, optional expiry |
| POST/GET/DELETE | `/files/{id}/links[/{link_id}]` | owner | anonymous links, expiry + download cap |
| GET | `/s/{token}` | anyone | `307` to a 60 s presigned URL; `410` if expired, revoked or used up |
| GET | `/admin/audit` | admin | filter by `action` (exact or `prefix.`), `outcome`, `actor_id`, `target_type`/`target_id`, `since`/`until`; keyset paging via `before_id` |
| GET | `/healthz`, `/readyz` | anyone | readiness checks Postgres, Redis and S3 |

Errors share one shape: `{"error": {"code": "permission_denied", "message": "..."}}`.

## Design decisions

- **Opaque refresh tokens, stored hashed.** Refresh tokens are 256-bit random strings. Only their SHA-256 is stored, so a database leak doesn't hand out sessions. They are opaque rather than JWTs because they must be revocable and single-use anyway, which needs a database row.
- **`token_version` instead of an access-token blocklist.** Each user row carries a counter that is embedded in every access token. The API already loads the user on each request, so comparing the counter costs nothing extra, and bumping it kills every outstanding access token at once.
- **Per-session revocation from the database, not a Redis denylist.** The usual answer for killing one access token early is a `jti`/`sid` denylist in Redis with a TTL. Here the refresh-token family already records whether a session is over, the user row is loaded on every request anyway, and the check rides along as an `EXISTS` on the indexed `family_id` in the same statement. That keeps one source of truth (no window where the database says revoked and the cache doesn't), and authenticated requests don't start failing when Redis does.
- **Concurrent refresh counts as reuse.** Two refreshes with the same token are indistinguishable from a replay, so the family is revoked. Real clients should serialize refreshes. A short grace window would be friendlier but weakens theft detection; this project chooses strictness.
- **Login throttling fails closed.** If Redis is down, logins return `503` rather than allowing unlimited guessing (`RATE_LIMIT_FAIL_OPEN=true` flips this). Every attempt counts against the account bucket, and a successful login clears it.
- **`X-Forwarded-For` is ignored by default.** Otherwise an attacker could rotate a spoofed header to get a fresh IP bucket on each try. Set `TRUST_PROXY_HEADERS=true` only behind a proxy you control.
- **404, not 403, for files you can't see.** This doesn't confirm that a file ID exists. Users who can see a file but lack the level for an action get `403`.
- **Downloads are always `Content-Disposition: attachment`.** An uploaded HTML or SVG file can't render as a page, so it can't run script. Storage keys are server-generated (`files/{owner}/{uuid}`), and user filenames are only display metadata.
- **Atomic download caps.** Redeeming a share link is a single conditional `UPDATE … WHERE download_count < max_downloads RETURNING`. Twelve concurrent hits on a 3-download link give exactly three redirects (there is a test for this), and the load test holds a 25-download link to exactly 25 out of 200 concurrent hits.
- **Argon2id** password hashing. Unknown emails still run a dummy verification, so response time doesn't reveal which accounts exist.
- **PKCE on OAuth** even for confidential clients, plus single-use `state` stored in Redis (`GETDEL`), bound to the provider and to the browser that started the sign-in. Accounts are linked by email only when the provider says that email is verified; otherwise an attacker could take over an existing account.
- **Verify uploads after the fact.** A presigned POST policy is only as good as the storage backend that enforces it (moto, for one, ignores it). The confirm step checks size, content type and checksum against the stored object, so a client can't swap in different bytes, even against a lax backend.
- **Audit ids are a Postgres identity, not UUIDs.** `created_at` is the transaction start time, so events inside one transaction tie; a monotonically increasing id gives a total order and a cheap keyset cursor. Retention would be done by a privileged role (or by partitioning by month and dropping old partitions), never by the app's own credentials.
- **Verification gates writes, not sign-in.** Blocking login until verification makes typos unrecoverable and pushes people to re-register; gating uploads and sharing is what actually stops an unverified address from being used to distribute files. The link targets a frontend page that POSTs the token, so mail scanners that prefetch links can't verify anything by a GET.
- **Cleanup keeps dead rows for a while.** Expired refresh tokens stay for the retention period, so for a week a replayed old token is still reported as reuse in the audit log instead of looking like garbage, and owners still see recently expired links. Deleting a rotated token never breaks its successor (`replaced_by_id` is `ON DELETE SET NULL`).
- **Reset tokens are bound to the password, not stored.** A table of used tokens would work, but binding the token to an HMAC of the password hash gives single use, "a newer reset wins" and "a password change revokes pending resets" for free. The HMAC (rather than a plain digest) keeps the readable JWT from carrying anything derived from the stored hash that could be checked offline.
- **Cookie delivery is opt-in per login.** API and mobile clients keep the simple JSON contract; browsers get the HttpOnly cookie. Mixing is safe because a body token always wins and never needs CSRF (a cross-site page can't read or send it).
- **TOTP over SMS or email codes.** It needs no delivery channel (nothing to intercept or SIM-swap, no provider bill) and works offline. It is implemented on `hmac` in ~40 lines and checked against the RFC 4226 and RFC 6238 test vectors rather than pulled in as a dependency. Passkeys (below) cover phishing resistance; TOTP stays for people without a platform authenticator.
- **The second factor applies to OAuth too.** A provider vouches for the first factor only; skipping TOTP there would make "Sign in with GitHub" a 2FA bypass for anyone who controls the linked GitHub account.
- **Passkeys through a vetted library, with the policy kept here.** CBOR, COSE keys and attestation formats are easy to get subtly wrong, so `py_webauthn` does the parsing and signature math; challenge storage, single use, account binding, counter policy, throttling and auditing are this app's. Only `none` attestation is requested: for a consumer-style app the AAGUID is recorded for display, and vetting authenticator makes would mean shipping the FIDO metadata service.
- **Pinned JWT algorithm and audience/issuer checks.** `alg=none` and algorithm substitution are rejected (there are tests for both).

## Configuration

All settings are environment variables (see [`.env.example`](.env.example) and `app/core/config.py`). Startup refuses a missing or short `JWT_SECRET` when `ENVIRONMENT=production`, and Swagger UI is disabled there.

## License

MIT
