# Progress

Handoff notes between build runs. Slot: Nov 20-21 2026 (runs at 10:40 AM, 4:40 PM, 10:40 PM Phoenix; the Nov 20 morning run was lost waiting for the repo, so work started ~11:30 AM Phoenix).

## Done (Nov 20, first working run)

- FastAPI app factory, env-driven settings, structured logging, security headers, request IDs, uniform error shape.
- Auth: Argon2id passwords with policy, JWT access tokens (pinned alg, iss/aud), opaque hashed refresh tokens with rotation, family revocation on reuse (row lock makes concurrent refresh deterministic), logout, logout-all, change-password, `token_version` for instant access-token invalidation.
- Login throttling: Redis Lua sliding window (Redis TIME clock), per-account and per-IP, fail-closed by default.
- OAuth: GitHub + Google, state + PKCE in Redis (single use, provider-bound), link by verified email only.
- RBAC: admin / member / guest permission matrix; admin user listing, role change, deactivation.
- Files: upload with size cap + SHA-256 + filename/content-type sanitising, presigned downloads (TTL clamped, always attachment), viewer/editor grants with expiry, anonymous share links (expiry, revocation, atomic download cap, per-IP throttle).
- Alembic initial migration (reversible, drift test), Dockerfile (non-root, healthcheck), docker-compose (API, migrate, Postgres, Redis, MinIO), GitHub Actions CI (ruff, strict mypy, tests with Postgres + Redis services, coverage, Docker build).
- README with Mermaid architecture and rotation diagrams, design decisions, API table.

## Done (Nov 20, evening run)

- First CI run on main was green (lint, tests, Docker build).
- **Audit log**: `audit_events` table (migration 0002) with an append-only trigger (UPDATE/DELETE raise), identity id for total ordering, no FK on actor so rows outlive users. `AuditLog` service stages success events in the action's own transaction and writes failures separately (`record_now`, which never turns a 4xx into a 500). Covers register, login success/failure (with reason), throttled logins, refresh-token reuse, logout, logout-all, password change, OAuth login, admin user changes (with a from/to diff), and the whole file lifecycle including anonymous share-link redemption and rejection. `GET /admin/audit` (new `audit:read` permission, admin only) with filters and keyset pagination.
- **Direct-to-S3 uploads** (migration 0003, `upload_intents`): `POST /files/uploads` returns a presigned POST pinned to key, exact size, content type and optional SHA-256; `POST /files/uploads/{id}/complete` re-verifies the stored object (S3 stored checksum, else streamed hash), deletes mismatches, and turns the intent into a file with the same id. Single-use, owner-scoped, expiring.
- Fixed a test leak: the lifespan test now truncates the rows it creates.
- README: new feature bullets, upload sequence diagram, audit section, API table rows, two new design decisions. `.env.example` has the new settings.

## Done (Nov 20, late run)

- CI was green for the evening run's push.
- **Cleanup worker** (`python -m app.cleanup`, `--once`, `--dry-run`, compose `cleanup` service): removes expired upload intents and their S3 objects (after a 1 h grace, longer than the 5-minute completion grace), refresh tokens and dead share links after a 7-day retention, and expired grants. Batches with `FOR UPDATE SKIP LOCKED`, rows before objects, one `maintenance.cleanup` audit event per productive sweep. Migration 0004 indexes `expires_at`.
- **Email verification**: `users.email_verified_at` (migration 0005, backfills OAuth-linked accounts). Stateless JWT link token (own audience, 24 h, bound to a fingerprint of the address). `POST /auth/verify-email`, `POST /auth/verify-email/resend` (capped 3/h per account). Unverified users get `403 email_not_verified` on uploads, grants and share links (`REQUIRE_VERIFIED_EMAIL`). Mailer abstraction: SMTP, or a logging mailer that redacts bodies in production; Mailpit in compose. Registration never fails on a mail outage.
- **Pre-account-takeover defense**: OAuth linking to an unverified password account removes the password and revokes its sessions and access tokens (audited).
- Test fixture `make_user` now marks users verified by default (`verified=False` for the new tests); audit tests count the new `auth.email_verification_sent` event.
- README: features, diagram, verification and cleanup sections, API rows, design decisions.

## Done (Nov 21, morning run)

- CI was green for the late run's push.
- **Password reset** (`POST /auth/password-reset/request`, `/confirm`; `app/services/password_reset.py`): always `202` with an identical body, mail sent as a background task after the response, throttled per IP and per hashed address (known or not). Token: 30-minute JWT, own audience, bound to user, address fingerprint and an HMAC of the current password hash, so it is single-use with no table, a newer reset kills older links, and change-password kills pending links. Confirm takes a row lock (concurrent confirms: exactly one wins), revokes all sessions/access tokens, verifies the address, works for OAuth-only accounts. Audited (`auth.password_reset_requested`, `auth.password_reset`, with failure reasons).
- **Browser sessions** (`app/api/session_cookies.py`): `X-Token-Delivery: cookie` on login puts the refresh token in an HttpOnly, Secure, SameSite=Strict cookie on `/auth` (body gets `refresh_token: null` plus `csrf_token`). `/auth/refresh` and `/auth/logout` fall back to the cookie and then require `X-CSRF-Token` = HMAC(key, refresh token) (signed double submit); body tokens win and need no CSRF. Logout clears cookies. CORS now allows credentials and the new headers; settings refuse `CORS_ORIGINS=["*"]` and `COOKIE_SECURE=false` in production.
- README: feature bullets, password reset and browser session sections (with a sequence diagram), API rows, two design decisions. `.env.example` has the new settings.

## Done (Nov 21, afternoon run)

- CI was green for the morning run's push.
- **TOTP two-factor auth** (`app/core/totp.py`, `app/services/mfa.py`, `app/api/routes/mfa.py`, migration 0006: `users.totp_secret/totp_enabled_at/totp_last_step`, `mfa_recovery_codes`). RFC 6238 on `hmac`, tested against the RFC 4226/6238 vectors, ±1 step drift.
  - Enrolment: `POST /auth/mfa/totp/setup` (needs password unless OAuth-only, and a verified email) then `/totp/enable` with a code, which returns 10 recovery codes. `GET /auth/mfa` for status.
  - Sign-in: login and the OAuth callback return `{mfa_required, mfa_token}` when 2FA is on; `POST /auth/mfa/verify` with a TOTP or recovery code returns tokens (cookie delivery supported). Challenge token: 5-minute JWT, own audience, single use (Redis `SET NX` on jti), bound to `token_version`.
  - Replay safety: last accepted step stored under a row lock (5 concurrent verifies with one code: exactly one wins); recovery codes consumed by one conditional UPDATE; codes stored as per-user HMACs.
  - Per-account throttle on every code check (`MFA_MAX_ATTEMPTS`/`MFA_WINDOW_SECONDS`), fails closed on Redis outage.
  - Seeds AES-256-GCM encrypted with the user id as AAD (`MFA_ENCRYPTION_KEY`, else derived from `JWT_SECRET` via HKDF).
  - `POST /auth/mfa/disable` (password + code), `POST /auth/mfa/recovery-codes` (regenerate, needs TOTP), `POST /admin/users/{id}/mfa/reset` (also ends sessions). OAuth pre-account-takeover path also clears any factor.
  - Audit actions `auth.mfa_setup_started/enabled/disabled/challenge_issued/failed/recovery_codes_regenerated`, `admin.mfa_reset`; logins record `{mfa: totp|recovery_code}`.
- `UserOut` now has `mfa_enabled`. `AuthService.login` was split into `authenticate` + `complete_login`.
- README: feature bullet, 2FA section with a sequence diagram, API rows, two design decisions; `.env.example` has the MFA settings.

## Done (Nov 21, final run: polish)

- CI was green for the afternoon run's push.
- **k6 load test** (`loadtest/k6/security-under-load.js`, `loadtest/run.sh`, `loadtest/README.md`), also a new `loadtest` CI job. Thresholds make k6 fail on drift:
  - 200 concurrent redemptions of a 25-download share link: exactly 25 redirects, 175 `410`.
  - 150 concurrent wrong-password logins on one account from 150 addresses: exactly 5 reach the password check, 145 `429` with `Retry-After`.
  - 40 signed-in users for 30 s: ~310 req/s, refresh p95 ~115 ms, `/users/me` p95 ~60 ms, no errors. The runner also fails if the API logged a `500`.
  - Checked that a wrong expectation (`LOGIN_MAX_PER_EMAIL=4`) makes k6 exit 99.
- README: load test section with results, layout block lists `loadtest/` and the newer services, stale test counts fixed (334, 99%).

## Improvement (Dec 5, 2026): passkeys

- **WebAuthn passkeys** (`app/services/passkeys.py`, `app/api/routes/passkeys.py`, migration 0007 `webauthn_credentials`, `py_webauthn` 3.0.1). Registration (verified email + password, user handle = UUID bytes, resident key + UV required, `excludeCredentials`), passwordless discoverable sign-in that skips TOTP, rename/remove, per-account cap (`WEBAUTHN_MAX_CREDENTIALS`).
- Challenges live in Redis under a random ceremony id and are taken with `GETDEL` (single use, concurrent answers win once); registration ceremonies are bound to their account. Counter regression (cloned key) refused after the signature check; synced passkeys at 0 work. Per-IP throttle, fails closed. Audit: `auth.passkey_registered`, `auth.passkey_removed`, `auth.passkey_login_failed` (with reason), `auth.login {method: passkey}`.
- Startup validation of `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGINS` (bare domain, origins on it, https except localhost).
- `tests/webauthn_authenticator.py`: software authenticator (none attestation, ES256 assertions) with knobs for each failure; 49 new tests.
- Ideas next: passkey as the second step after a password (instead of TOTP); OAuth callback handoff to a frontend with a one-time code.

## Improvement (Dec 10, 2026): sessions and devices

- Access tokens carry `sid` (the refresh-token family id). `get_current_user` loads the user and `EXISTS(unrevoked token in that family)` in one query, so logout, per-device sign-out and refresh-reuse detection end that session's access tokens immediately. Tokens without `sid` (pre-deploy) still pass until they expire.
- `GET /auth/sessions`, `DELETE /auth/sessions/{id}`, `POST /auth/sessions/revoke-others`; admin `GET/DELETE /admin/users/{id}/sessions[/{sid}]`. Audit: `auth.session_revoked` (`by_admin`), `auth.sessions_revoked_others` (`count`, `kept`). No migration: the existing `family_id` index serves the check.
- `tests/api/test_sessions.py` (13 tests, incl. the thief's access token dying on reuse detection and a forged `sid` being refused) + 3 unit cases for `sid` decoding.
- Ideas next: passkey as the second step after a password; OAuth callback handoff with a one-time code; "new sign-in" email for an unseen device.

## Improvement (Dec 16, 2026): passkey as the second factor

- On 2FA accounts, a passkey answers the challenge from password/OAuth sign-in instead of a TOTP code. `POST /auth/mfa/passkey/options {mfa_token}` (live challenge only; options list the account's passkeys, UV preferred) then `POST /auth/mfa/verify {mfa_token, passkey: {ceremony_id, credential}}`. Challenge and `/auth/mfa` responses list `methods` (passkey first when one exists). No migration.
- `PasskeyService._check_assertion` is shared by passwordless sign-in and the second step (`require_user_verification` True/False). Ceremonies stored under `webauthn:mfa:*`, bound to the account; credential lookup scoped to the account. Failures audit as `auth.mfa_failed` (`passkey_<reason>`) and share the per-account MFA throttle; options have their own limit (2x).
- `tests/api/test_mfa_passkey.py`: 18 tests (another account's key, cross-account and passwordless ceremonies, replay, phishing origin, forged signature, cloned counter, throttle, cookie delivery, OAuth path).
- Ideas next: passkey-only 2FA (no TOTP needed, recovery codes issued on opt-in); allow a passkey for disable/regenerate; "new sign-in" email for an unseen device.

## Improvement (Dec 24, 2026): OAuth for browser apps

- **Login CSRF fixed**: `state` was not tied to a browser, so a victim opening an attacker's callback link was signed in to the attacker's account. `/authorize` now sets a per-sign-in `__Host-safs_oauth_*` cookie (`app/api/oauth_cookies.py`, SameSite=Lax) and stores its hash with the state; `OAuthService.consume_state` checks it. Audit: `auth.oauth_failed` (`browser_mismatch`, `bad_code_verifier`, `stale_sign_in`).
- **Frontend handoff**: `/authorize?redirect_uri&code_challenge&code_challenge_method=S256&state` (exact allowlist `OAUTH_FRONTEND_REDIRECT_URIS`, validated at startup), callback redirects with a one-time code or `error`, `POST /auth/oauth/token {code, code_verifier}` answers like `/auth/login` (cookie delivery, 2FA challenge). Codes: Redis, hashed key, 60 s, `GETDEL`, bound to `token_version`. JSON callback unchanged when no `redirect_uri` is sent.
- Provider `?error=` callbacks used to be a 422; malformed provider replies used to be a 500; a Redis outage is now a 503.
- `tests/api/test_oauth_handoff.py` (36 tests) + 7 config cases. The shared `client` fixture now runs on https so Secure cookies behave as in a browser. Also checked in real Chromium with a fake provider on another site (sign-in, decline, attack link).
- Sign-ins in flight during the deploy have to be restarted (their state has no cookie).
- Ideas next: "new sign-in" email for an unseen device; passkey-only 2FA with recovery codes on opt-in.

## Improvement (Dec 31, 2026): new sign-in emails

- Every sign-in path (password, OAuth JSON and handoff, 2FA, passkey) now ends in `SignIn.complete` (`app/api/sign_in.py`): opens the session, checks the per-account device cookie (`app/api/device_cookie.py`), schedules the mail after the response. Logic in `app/services/devices.py`, table `known_devices` (migration 0008), swept by the cleanup worker after `KNOWN_DEVICE_TTL_SECONDS`.
- Revoking someone else's session forgets its device; sign-out-everywhere, password change and reset forget all; plain logout keeps it. Unverified accounts are neither mailed nor remembered. First device of an account under an hour old is trusted unless a session was already ended.
- Existing users get one mail at their first sign-in after the deploy (their browsers have no cookie yet).
- `tests/api/test_new_device.py`, `tests/unit/test_devices.py`, one cleanup test: 37 new tests. Two existing tests that asserted "no cookies at all" now assert that the device cookie is the only one.
- Ideas next: `client_info` trusts the leftmost `X-Forwarded-For` entry, which a client can forge behind an appending proxy (per-IP limits, audit IPs): count trusted hops instead; passkey-only 2FA with recovery codes on opt-in; mails for password, 2FA and passkey changes.

## Test status (final)

- **ALL TESTS PASSING**: 497 passed, 0 failed, 99% line+branch coverage (334 at the end of the slot, then 49 with passkeys, 16 with sessions, 18 with passkey 2FA, 43 with OAuth for browser apps, 37 with new sign-in emails). Two of them need a real Redis (`TEST_REDIS_URL`).
- `ruff check`, `ruff format --check`, `mypy --strict` (app + tests) all clean.
- k6 load test passes all thresholds (3 runs locally).
- Docker image not built in the sandbox (package downloads are blocked there); CI builds it.

## Slot finished

This slot ended Nov 21 (Phoenix). Scheduled runs move on to the next project; nothing more is planned here. Ideas if Manan comes back to it:

1. "New sign-in" email for a device that hasn't been seen before.
2. A small React frontend or a deployed demo.

## Local test setup used in the sandbox

Postgres 16 binaries at /usr/lib/postgresql/16/bin (initdb into /var/tmp/pgdata, trust auth), `redis-server` on 6379, `createdb fileshare_test`. Tests start a moto S3 server themselves.
