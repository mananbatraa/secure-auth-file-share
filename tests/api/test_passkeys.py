"""Passkeys (WebAuthn): registration, passwordless sign-in, management."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import select, update

from app.core.security import utcnow
from app.models import AuditEvent, User, WebAuthnCredential
from app.resources import Resources
from tests.conftest import PASSWORD, TestUser, UserFactory
from tests.webauthn_authenticator import SoftAuthenticator, b64url, b64url_decode

COOKIE_MODE = {"X-Token-Delivery": "cookie"}


async def events(resources: Resources, action: str) -> list[AuditEvent]:
    async with resources.sessionmaker() as s:
        rows = await s.scalars(
            select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.id)
        )
        return list(rows)


async def stored(resources: Resources, user_id: str) -> list[WebAuthnCredential]:
    async with resources.sessionmaker() as s:
        rows = await s.scalars(
            select(WebAuthnCredential).where(WebAuthnCredential.user_id == uuid.UUID(user_id))
        )
        return list(rows)


async def reg_options(
    client: httpx.AsyncClient, user: TestUser, password: str | None = PASSWORD
) -> httpx.Response:
    body = {"password": password} if password is not None else {}
    return await client.post("/auth/passkeys/register/options", json=body, headers=user.headers)


async def register(
    client: httpx.AsyncClient,
    user: TestUser,
    auth: SoftAuthenticator | None = None,
    name: str | None = None,
) -> tuple[SoftAuthenticator, httpx.Response]:
    auth = auth or SoftAuthenticator()
    r = await reg_options(client, user)
    assert r.status_code == 200, r.text
    ceremony = r.json()
    body: dict[str, Any] = {
        "ceremony_id": ceremony["ceremony_id"],
        "credential": auth.create(ceremony["public_key"]),
    }
    if name:
        body["name"] = name
    r = await client.post("/auth/passkeys/register/verify", json=body, headers=user.headers)
    return auth, r


async def login_options(client: httpx.AsyncClient) -> dict[str, Any]:
    r = await client.post("/auth/passkeys/login/options")
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


async def passkey_login(
    client: httpx.AsyncClient,
    auth: SoftAuthenticator,
    *,
    headers: dict[str, str] | None = None,
    **get_kwargs: Any,
) -> httpx.Response:
    ceremony = await login_options(client)
    return await client.post(
        "/auth/passkeys/login/verify",
        json={
            "ceremony_id": ceremony["ceremony_id"],
            "credential": auth.get(ceremony["public_key"], **get_kwargs),
        },
        headers=headers,
    )


async def last_failure_reason(resources: Resources) -> str:
    rows = await events(resources, "auth.passkey_login_failed")
    assert rows, "no failure was audited"
    assert rows[-1].outcome == "failure"
    reason: str = rows[-1].details["reason"]
    return reason


# --- registration ---------------------------------------------------------------------
async def test_registration_options_follow_the_passkey_profile(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    user = await make_user()
    r = await reg_options(client, user)
    assert r.status_code == 200
    options = r.json()["public_key"]
    assert options["rp"] == {"id": "localhost", "name": "Secure File Share"}
    # The user handle is the account's opaque id, never the email address.
    assert b64url_decode(options["user"]["id"]) == uuid.UUID(user.id).bytes
    assert options["authenticatorSelection"]["residentKey"] == "required"
    assert options["authenticatorSelection"]["userVerification"] == "required"
    assert options["attestation"] == "none"
    assert options["excludeCredentials"] == []
    assert len(b64url_decode(options["challenge"])) >= 32
    assert options["timeout"] == 300_000


async def test_register_list_and_audit(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, r = await register(client, user, name="MacBook Touch ID")
    assert r.status_code == 201, r.text
    created = r.json()
    assert created["name"] == "MacBook Touch ID"
    assert created["device_type"] == "single_device"
    assert created["backed_up"] is False
    assert created["transports"] == ["hybrid", "internal"]
    assert created["aaguid"] == "00000000-0000-0000-0000-000000000000"
    assert created["last_used_at"] is None

    listed = (await client.get("/auth/passkeys", headers=user.headers)).json()
    assert [p["id"] for p in listed] == [created["id"]]
    rows = await stored(resources, user.id)
    assert rows[0].credential_id == auth.credential_id
    assert rows[0].sign_count == 0
    audit = await events(resources, "auth.passkey_registered")
    assert [e.outcome for e in audit] == ["success"]
    assert audit[0].target_id == created["id"]


async def test_default_name_and_synced_passkey_flags(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    user = await make_user()
    _, r = await register(client, user, SoftAuthenticator(synced=True))
    assert r.status_code == 201, r.text
    assert r.json()["name"] == "Passkey"
    assert r.json()["device_type"] == "multi_device"
    assert r.json()["backed_up"] is True


async def test_second_registration_excludes_existing_credentials(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    user = await make_user()
    auth, r = await register(client, user)
    assert r.status_code == 201
    options = (await reg_options(client, user)).json()["public_key"]
    assert [c["id"] for c in options["excludeCredentials"]] == [b64url(auth.credential_id)]


async def test_registration_needs_a_verified_email(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    user = await make_user(verified=False)
    r = await reg_options(client, user)
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "email_not_verified"


@pytest.mark.parametrize("password", [None, "wrong-password-123"])
async def test_registration_needs_the_password(
    client: httpx.AsyncClient,
    make_user: UserFactory,
    resources: Resources,
    password: str | None,
) -> None:
    user = await make_user()
    r = await reg_options(client, user, password=password)
    assert r.status_code == 401
    audit = await events(resources, "auth.passkey_registered")
    assert [(e.outcome, e.details["reason"]) for e in audit] == [("failure", "bad_password")]


async def test_oauth_only_account_registers_without_a_password(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    async with resources.sessionmaker() as s:
        await s.execute(update(User).where(User.email == user.email).values(hashed_password=None))
        await s.commit()
    r = await reg_options(client, user, password=None)
    assert r.status_code == 200, r.text


async def test_registration_options_are_throttled_per_account(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    for _ in range(resources.settings.mfa_max_attempts):
        assert (await reg_options(client, user, password="wrong-guess-123")).status_code == 401
    r = await reg_options(client, user)
    assert r.status_code == 429
    assert "Retry-After" in r.headers


async def test_registration_ceremony_is_single_use(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    ceremony = (await reg_options(client, user)).json()
    body = {
        "ceremony_id": ceremony["ceremony_id"],
        "credential": SoftAuthenticator().create(ceremony["public_key"]),
    }
    first = await client.post("/auth/passkeys/register/verify", json=body, headers=user.headers)
    assert first.status_code == 201
    body["credential"] = SoftAuthenticator().create(ceremony["public_key"])
    second = await client.post("/auth/passkeys/register/verify", json=body, headers=user.headers)
    assert second.status_code == 400
    assert second.json()["error"]["code"] == "passkey_registration_failed"
    assert len(await stored(resources, user.id)) == 1


async def test_registration_ceremony_is_bound_to_its_account(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    alice = await make_user()
    mallory = await make_user()
    ceremony = (await reg_options(client, alice)).json()
    r = await client.post(
        "/auth/passkeys/register/verify",
        json={
            "ceremony_id": ceremony["ceremony_id"],
            "credential": SoftAuthenticator().create(ceremony["public_key"]),
        },
        headers=mallory.headers,
    )
    assert r.status_code == 400
    assert await stored(resources, mallory.id) == []
    audit = await events(resources, "auth.passkey_registered")
    assert audit[-1].details["reason"] == "unknown_ceremony"


@pytest.mark.parametrize(
    "auth",
    [
        pytest.param(SoftAuthenticator(origin="https://evil.example"), id="phishing-origin"),
        pytest.param(SoftAuthenticator(rp_id="evil.example"), id="other-rp-id"),
        pytest.param(SoftAuthenticator(user_verified=False), id="no-user-verification"),
    ],
)
async def test_registration_rejects_bad_attestations(
    client: httpx.AsyncClient,
    make_user: UserFactory,
    resources: Resources,
    auth: SoftAuthenticator,
) -> None:
    user = await make_user()
    _, r = await register(client, user, auth)
    assert r.status_code == 400
    assert await stored(resources, user.id) == []
    audit = await events(resources, "auth.passkey_registered")
    assert audit[-1].details["reason"] == "invalid_attestation"


async def test_a_credential_can_only_be_registered_once(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    alice = await make_user()
    bob = await make_user()
    auth, r = await register(client, alice)
    assert r.status_code == 201
    _, again = await register(client, bob, SoftAuthenticator(credential_id=auth.credential_id))
    assert again.status_code == 409


async def test_passkey_count_is_capped(
    client: httpx.AsyncClient,
    make_user: UserFactory,
    resources: Resources,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(resources.settings, "webauthn_max_credentials", 1)
    user = await make_user()
    _, r = await register(client, user)
    assert r.status_code == 201
    r = await reg_options(client, user)
    assert r.status_code == 409


# --- sign-in ----------------------------------------------------------------------------
async def test_login_options_ask_for_a_discoverable_verified_credential(
    client: httpx.AsyncClient,
) -> None:
    ceremony = await login_options(client)
    options = ceremony["public_key"]
    assert options["rpId"] == "localhost"
    assert options["userVerification"] == "required"
    assert options["allowCredentials"] == []
    assert len(ceremony["ceremony_id"]) >= 16


async def test_passwordless_sign_in(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, r = await register(client, user)
    passkey_id = r.json()["id"]

    r = await passkey_login(client, auth)
    assert r.status_code == 200, r.text
    tokens = r.json()
    me = await client.get(
        "/users/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    assert me.json()["id"] == user.id
    refreshed = await client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refreshed.status_code == 200

    row = (await stored(resources, user.id))[0]
    assert row.sign_count == 1
    assert row.last_used_at is not None
    logins = await events(resources, "auth.login")
    assert logins[-1].details == {"method": "passkey", "passkey_id": passkey_id}

    # The counter keeps moving forward on every use.
    assert (await passkey_login(client, auth)).status_code == 200
    assert (await stored(resources, user.id))[0].sign_count == 2


async def test_passkey_sign_in_skips_the_totp_step(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    async with resources.sessionmaker() as s:
        await s.execute(
            update(User).where(User.email == user.email).values(totp_enabled_at=utcnow())
        )
        await s.commit()
    by_password = await client.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    assert by_password.json()["mfa_required"] is True
    by_passkey = await passkey_login(client, auth)
    assert by_passkey.status_code == 200
    assert "access_token" in by_passkey.json()


async def test_synced_passkeys_with_a_zero_counter_keep_working(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, _ = await register(client, user, SoftAuthenticator(synced=True))
    for _ in range(3):
        assert (await passkey_login(client, auth)).status_code == 200
    assert (await stored(resources, user.id))[0].sign_count == 0


async def test_cookie_delivery(client: httpx.AsyncClient, make_user: UserFactory) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    r = await passkey_login(client, auth, headers=COOKIE_MODE)
    assert r.status_code == 200
    assert r.json()["refresh_token"] is None
    assert r.json()["csrf_token"]
    assert any("safs_refresh=" in h for h in r.headers.get_list("set-cookie"))


async def test_login_ceremony_is_single_use(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    ceremony = await login_options(client)
    body = {
        "ceremony_id": ceremony["ceremony_id"],
        "credential": auth.get(ceremony["public_key"]),
    }
    assert (await client.post("/auth/passkeys/login/verify", json=body)).status_code == 200
    replay = await client.post("/auth/passkeys/login/verify", json=body)
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "invalid_passkey"
    assert await last_failure_reason(resources) == "unknown_ceremony"


async def test_an_assertion_for_one_challenge_fails_another(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    old = auth.get((await login_options(client))["public_key"])
    fresh = await login_options(client)
    r = await client.post(
        "/auth/passkeys/login/verify",
        json={"ceremony_id": fresh["ceremony_id"], "credential": old},
    )
    assert r.status_code == 401
    assert await last_failure_reason(resources) == "invalid_assertion"


async def test_concurrent_answers_to_one_challenge_win_once(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    ceremony = await login_options(client)
    credential = auth.get(ceremony["public_key"])
    results = await asyncio.gather(
        *(
            client.post(
                "/auth/passkeys/login/verify",
                json={"ceremony_id": ceremony["ceremony_id"], "credential": credential},
            )
            for _ in range(5)
        )
    )
    assert sorted(r.status_code for r in results) == [200, 401, 401, 401, 401]


async def test_wrong_signature_is_rejected(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    r = await passkey_login(client, auth, sign_with=ec.generate_private_key(ec.SECP256R1()))
    assert r.status_code == 401
    assert await last_failure_reason(resources) == "invalid_assertion"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        pytest.param({"origin": "https://evil.example"}, "invalid_assertion", id="phishing"),
        pytest.param({"rp_id": "evil.example"}, "invalid_assertion", id="other-rp-id"),
        pytest.param({"user_verified": False}, "invalid_assertion", id="no-uv"),
    ],
)
async def test_assertion_checks(
    client: httpx.AsyncClient,
    make_user: UserFactory,
    resources: Resources,
    change: dict[str, Any],
    reason: str,
) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    for key, value in change.items():
        setattr(auth, key, value)
    r = await passkey_login(client, auth)
    assert r.status_code == 401
    assert await last_failure_reason(resources) == reason
    assert (await stored(resources, user.id))[0].last_used_at is None


async def test_a_counter_that_goes_backwards_flags_a_cloned_authenticator(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    for _ in range(3):
        assert (await passkey_login(client, auth)).status_code == 200
    auth.sign_count = 1  # the clone is behind the original
    r = await passkey_login(client, auth)
    assert r.status_code == 401
    assert await last_failure_reason(resources) == "sign_count_regressed"
    assert (await stored(resources, user.id))[0].sign_count == 3


async def test_unknown_credential(client: httpx.AsyncClient, resources: Resources) -> None:
    r = await passkey_login(client, SoftAuthenticator(user_handle=uuid.uuid4().bytes))
    assert r.status_code == 401
    assert await last_failure_reason(resources) == "unknown_credential"


async def test_user_handle_must_match_the_credential_owner(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    auth.user_handle = uuid.uuid4().bytes
    r = await passkey_login(client, auth)
    assert r.status_code == 401
    assert await last_failure_reason(resources) == "user_handle_mismatch"


async def test_assertion_without_user_handle_is_accepted(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    auth.user_handle = None  # allowed for non-discoverable flows; the credential decides
    assert (await passkey_login(client, auth)).status_code == 200


async def test_deactivated_user_cannot_sign_in(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, _ = await register(client, user)
    async with resources.sessionmaker() as s:
        await s.execute(update(User).where(User.email == user.email).values(is_active=False))
        await s.commit()
    r = await passkey_login(client, auth)
    assert r.status_code == 401
    assert await last_failure_reason(resources) == "inactive_user"


async def test_malformed_credential(client: httpx.AsyncClient, resources: Resources) -> None:
    ceremony = await login_options(client)
    r = await client.post(
        "/auth/passkeys/login/verify",
        json={"ceremony_id": ceremony["ceremony_id"], "credential": {"type": "public-key"}},
    )
    assert r.status_code == 401
    assert await last_failure_reason(resources) == "malformed_credential"


async def test_sign_in_is_throttled_per_ip(client: httpx.AsyncClient, resources: Resources) -> None:
    for _ in range(resources.settings.login_max_attempts_per_ip):
        await login_options(client)
    r = await client.post("/auth/passkeys/login/options")
    assert r.status_code == 429


async def test_redis_outage_fails_closed(
    client: httpx.AsyncClient, resources: Resources, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def down(*_: object, **__: object) -> None:
        raise RedisConnectionError("down")

    monkeypatch.setattr(resources.redis, "set", down)
    r = await client.post("/auth/passkeys/login/options")
    assert r.status_code == 503
    monkeypatch.setattr(resources.redis, "getdel", down)
    r = await client.post(
        "/auth/passkeys/login/verify",
        json={"ceremony_id": "x" * 32, "credential": {}},
    )
    assert r.status_code == 503


# --- management -------------------------------------------------------------------------
async def test_rename_and_delete(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    auth, r = await register(client, user)
    passkey_id = r.json()["id"]
    r = await client.patch(
        f"/auth/passkeys/{passkey_id}", json={"name": "YubiKey 5C"}, headers=user.headers
    )
    assert r.status_code == 200
    assert r.json()["name"] == "YubiKey 5C"

    r = await client.delete(f"/auth/passkeys/{passkey_id}", headers=user.headers)
    assert r.status_code == 204
    assert await stored(resources, user.id) == []
    audit = await events(resources, "auth.passkey_removed")
    assert audit[0].details == {"name": "YubiKey 5C"}
    # A removed passkey no longer signs in.
    r = await passkey_login(client, auth)
    assert r.status_code == 401
    assert await last_failure_reason(resources) == "unknown_credential"


async def test_cannot_touch_someone_elses_passkey(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    alice = await make_user()
    mallory = await make_user()
    _, r = await register(client, alice)
    passkey_id = r.json()["id"]
    r = await client.delete(f"/auth/passkeys/{passkey_id}", headers=mallory.headers)
    assert r.status_code == 404
    r = await client.patch(
        f"/auth/passkeys/{passkey_id}", json={"name": "mine"}, headers=mallory.headers
    )
    assert r.status_code == 404
    assert (await client.get("/auth/passkeys", headers=mallory.headers)).json() == []
    assert len((await client.get("/auth/passkeys", headers=alice.headers)).json()) == 1


async def test_endpoints_need_a_session(client: httpx.AsyncClient) -> None:
    assert (await client.get("/auth/passkeys")).status_code == 401
    r = await client.post("/auth/passkeys/register/options", json={})
    assert r.status_code == 401
