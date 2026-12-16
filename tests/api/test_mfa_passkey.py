"""A passkey as the second sign-in step (after a password or OAuth) on 2FA accounts."""

from __future__ import annotations

import dataclasses
from typing import Any

import httpx
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import ec

from app.resources import Resources
from tests.api.test_mfa import Clock, Enrolled, challenge_for, enroll, events, verify
from tests.api.test_oauth import _start, mock_github
from tests.api.test_passkeys import login_options, passkey_login, register, stored
from tests.conftest import PASSWORD, TestUser, UserFactory
from tests.webauthn_authenticator import SoftAuthenticator, b64url


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr("app.services.mfa.current_time", lambda: c.t)
    return c


async def enrolled_with_passkey(
    client: httpx.AsyncClient, user: TestUser, clock: Clock, **authenticator: Any
) -> tuple[Enrolled, SoftAuthenticator]:
    enrolled = await enroll(client, user, clock)
    auth, r = await register(client, user, SoftAuthenticator(**authenticator))
    assert r.status_code == 201, r.text
    return enrolled, auth


async def passkey_options(client: httpx.AsyncClient, token: str) -> httpx.Response:
    return await client.post("/auth/mfa/passkey/options", json={"mfa_token": token})


async def answer(
    client: httpx.AsyncClient,
    token: str,
    auth: SoftAuthenticator,
    *,
    ceremony: dict[str, Any] | None = None,
    **get_kwargs: Any,
) -> httpx.Response:
    if ceremony is None:
        r = await passkey_options(client, token)
        assert r.status_code == 200, r.text
        ceremony = r.json()
    return await client.post(
        "/auth/mfa/verify",
        json={
            "mfa_token": token,
            "passkey": {
                "ceremony_id": ceremony["ceremony_id"],
                "credential": auth.get(ceremony["public_key"], **get_kwargs),
            },
        },
    )


async def last_failure(resources: Resources) -> dict[str, Any]:
    details: dict[str, Any] = (await events(resources, "auth.mfa_failed"))[-1].details
    return details


# --- advertising the method -------------------------------------------------------------
async def test_challenge_and_status_offer_passkey_only_when_one_is_registered(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock
) -> None:
    user = await make_user()
    r = await client.get("/auth/mfa", headers=user.headers)
    assert r.json()["methods"] == []
    await enroll(client, user, clock)
    r = await client.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.json()["methods"] == ["totp", "recovery_code"]
    await register(client, user)
    r = await client.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.json()["methods"] == ["passkey", "totp", "recovery_code"]
    r = await client.get("/auth/mfa", headers=user.headers)
    assert r.json()["methods"] == ["passkey", "totp", "recovery_code"]


async def test_options_list_only_this_accounts_passkeys(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock
) -> None:
    user = await make_user()
    _, mine = await enrolled_with_passkey(client, user, clock)
    other = await make_user()
    await register(client, other)
    r = await passkey_options(client, await challenge_for(client, user.email))
    assert r.status_code == 200, r.text
    public_key = r.json()["public_key"]
    assert [c["id"] for c in public_key["allowCredentials"]] == [b64url(mine.credential_id)]
    assert public_key["allowCredentials"][0]["transports"] == ["hybrid", "internal"]
    # The password already was the knowledge factor: a plain security key is enough.
    assert public_key["userVerification"] == "preferred"


# --- signing in -------------------------------------------------------------------------
async def test_password_then_passkey_signs_in(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    user = await make_user()
    _, auth = await enrolled_with_passkey(client, user, clock)
    r = await answer(client, await challenge_for(client, user.email), auth)
    assert r.status_code == 200, r.text
    tokens = r.json()
    me = await client.get(
        "/users/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    assert me.json()["email"] == user.email
    [row] = await stored(resources, user.id)
    assert row.sign_count == auth.sign_count == 1
    assert row.last_used_at is not None
    login = (await events(resources, "auth.login"))[-1]
    assert login.details == {"mfa": "passkey", "passkey_id": str(row.id)}


async def test_security_key_without_user_verification_is_enough_as_a_second_factor(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    user = await make_user()
    _, auth = await enrolled_with_passkey(client, user, clock)
    auth.user_verified = False  # a security key touched, no PIN
    r = await answer(client, await challenge_for(client, user.email), auth)
    assert r.status_code == 200, r.text
    # ...but alone (passwordless) it is one factor, so that sign-in still refuses it.
    r = await passkey_login(client, auth)
    assert r.status_code == 401


async def test_oauth_login_second_step_with_a_passkey(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    user = await make_user("octo@example.com")
    _, auth = await enrolled_with_passkey(client, user, clock)
    q = await _start(client, "github")
    with respx.mock as router:
        mock_github(router)
        r = await client.get(
            "/auth/oauth/github/callback", params={"code": "abc", "state": q["state"][0]}
        )
    body = r.json()
    assert body["methods"][0] == "passkey"
    r = await answer(client, body["mfa_token"], auth)
    assert r.status_code == 200, r.text
    [event] = await events(resources, "auth.oauth_login")
    assert event.details["mfa"] == "passkey"
    assert event.details["provider"] == "github"


async def test_cookie_delivery(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock
) -> None:
    user = await make_user()
    _, auth = await enrolled_with_passkey(client, user, clock)
    token = await challenge_for(client, user.email)
    ceremony = (await passkey_options(client, token)).json()
    r = await client.post(
        "/auth/mfa/verify",
        json={
            "mfa_token": token,
            "passkey": {
                "ceremony_id": ceremony["ceremony_id"],
                "credential": auth.get(ceremony["public_key"]),
            },
        },
        headers={"X-Token-Delivery": "cookie"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["refresh_token"] is None
    assert "safs_refresh" in r.cookies


# --- what must fail ---------------------------------------------------------------------
async def test_another_accounts_passkey_is_refused(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    victim = await make_user()
    victim_mfa, _ = await enrolled_with_passkey(client, victim, clock)
    attacker = await make_user()
    attacker_key, r = await register(client, attacker)
    assert r.status_code == 201
    # The attacker knows the victim's password and answers with their own passkey.
    attacker_key.user_handle = None  # drop the handle, so only the credential id decides
    token = await challenge_for(client, victim.email)
    r = await answer(client, token, attacker_key)
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "invalid_mfa_code"
    assert (await last_failure(resources))["reason"] == "passkey_unknown_credential"
    # A failed answer leaves the challenge usable for the real owner.
    r = await verify(client, token, code=victim_mfa.code(clock))
    assert r.status_code == 200


async def test_ceremony_is_single_use_and_bound_to_its_account(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    a = await make_user()
    _, a_key = await enrolled_with_passkey(client, a, clock)
    b = await make_user()
    _, b_key = await enrolled_with_passkey(client, b, clock)
    a_token = await challenge_for(client, a.email)
    b_token = await challenge_for(client, b.email)
    a_ceremony = (await passkey_options(client, a_token)).json()
    # b's challenge with a ceremony started for a: refused, whoever's key answers.
    r = await answer(client, b_token, b_key, ceremony=a_ceremony)
    assert r.status_code == 401
    assert (await last_failure(resources))["reason"] == "passkey_unknown_ceremony"
    # The failed attempt spent a's ceremony too: no replay later.
    r = await answer(client, a_token, a_key, ceremony=a_ceremony)
    assert r.status_code == 401
    assert (await last_failure(resources))["reason"] == "passkey_unknown_ceremony"


async def test_passwordless_ceremony_cannot_answer_the_second_step(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    user = await make_user()
    _, auth = await enrolled_with_passkey(client, user, clock)
    ceremony = await login_options(client)  # a /auth/passkeys/login ceremony
    r = await answer(client, await challenge_for(client, user.email), auth, ceremony=ceremony)
    assert r.status_code == 401
    assert (await last_failure(resources))["reason"] == "passkey_unknown_ceremony"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        pytest.param({"origin": "https://evil.example"}, "passkey_invalid_assertion", id="phish"),
        pytest.param({"rp_id": "evil.example"}, "passkey_invalid_assertion", id="other-rp-id"),
    ],
)
async def test_tampered_assertions_are_refused(
    client: httpx.AsyncClient,
    make_user: UserFactory,
    clock: Clock,
    resources: Resources,
    change: dict[str, Any],
    reason: str,
) -> None:
    user = await make_user()
    _, auth = await enrolled_with_passkey(client, user, clock)
    r = await answer(
        client, await challenge_for(client, user.email), dataclasses.replace(auth, **change)
    )
    assert r.status_code == 401
    assert (await last_failure(resources))["reason"] == reason


async def test_forged_signature_is_refused(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    user = await make_user()
    _, auth = await enrolled_with_passkey(client, user, clock)
    r = await answer(
        client,
        await challenge_for(client, user.email),
        auth,
        sign_with=ec.generate_private_key(ec.SECP256R1()),
    )
    assert r.status_code == 401
    assert (await last_failure(resources))["reason"] == "passkey_invalid_assertion"


async def test_cloned_authenticator_is_refused(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    user = await make_user()
    _, auth = await enrolled_with_passkey(client, user, clock)
    assert (await answer(client, await challenge_for(client, user.email), auth)).status_code == 200
    auth.sign_count = 0  # the clone is behind the original
    r = await answer(client, await challenge_for(client, user.email), auth)
    assert r.status_code == 401
    assert (await last_failure(resources))["reason"] == "passkey_sign_count_regressed"
    assert (await stored(resources, user.id))[0].sign_count == 1


async def test_passkey_failures_share_the_second_factor_throttle(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    user = await make_user()
    enrolled, auth = await enrolled_with_passkey(client, user, clock)
    token = await challenge_for(client, user.email)
    forged = ec.generate_private_key(ec.SECP256R1())
    for _ in range(resources.settings.mfa_max_attempts):
        assert (await answer(client, token, auth, sign_with=forged)).status_code == 401
    r = await answer(client, token, auth)
    assert r.status_code == 429
    assert (await verify(client, token, code=enrolled.code(clock))).status_code == 429


async def test_passkey_and_a_code_together_are_refused(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock
) -> None:
    user = await make_user()
    enrolled, auth = await enrolled_with_passkey(client, user, clock)
    token = await challenge_for(client, user.email)
    ceremony = (await passkey_options(client, token)).json()
    r = await client.post(
        "/auth/mfa/verify",
        json={
            "mfa_token": token,
            "code": enrolled.code(clock),
            "passkey": {
                "ceremony_id": ceremony["ceremony_id"],
                "credential": auth.get(ceremony["public_key"]),
            },
        },
    )
    assert r.status_code == 422


async def test_options_need_a_live_challenge(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock
) -> None:
    user = await make_user()
    _, auth = await enrolled_with_passkey(client, user, clock)
    r = await passkey_options(client, "x" * 40)
    assert r.json()["error"]["code"] == "invalid_mfa_token"
    r = await passkey_options(client, user.access_token)
    assert r.json()["error"]["code"] == "invalid_mfa_token"
    token = await challenge_for(client, user.email)
    assert (await answer(client, token, auth)).status_code == 200
    # Spent challenge: no more ceremonies for it.
    r = await passkey_options(client, token)
    assert r.json()["error"]["code"] == "invalid_mfa_token"
    # Logout everywhere (token_version bump) kills pending challenges here too.
    token = await challenge_for(client, user.email)
    assert (await client.post("/auth/logout-all", headers=user.headers)).status_code == 204
    r = await passkey_options(client, token)
    assert r.json()["error"]["code"] == "invalid_mfa_token"


async def test_options_for_an_account_without_passkeys(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock
) -> None:
    user = await make_user()
    await enroll(client, user, clock)
    r = await passkey_options(client, await challenge_for(client, user.email))
    assert r.status_code == 409


async def test_starting_ceremonies_is_throttled(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    user = await make_user()
    await enrolled_with_passkey(client, user, clock)
    token = await challenge_for(client, user.email)
    for _ in range(resources.settings.mfa_max_attempts * 2):
        assert (await passkey_options(client, token)).status_code == 200
    assert (await passkey_options(client, token)).status_code == 429
