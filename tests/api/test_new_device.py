"""New sign-in emails: who gets one, who doesn't, and what an attacker can't do about it."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select, update

from app.api import device_cookie
from app.core.rbac import Role
from app.core.security import hash_opaque_token, utcnow
from app.main import create_app
from app.models import AuditEvent, KnownDevice, User
from app.resources import Resources
from app.services import devices
from app.services.mailer import Mail
from tests.api.test_mfa import Clock, challenge_for, enroll, verify
from tests.api.test_oauth_handoff import authorize, callback, handoff_code, redeem
from tests.api.test_passkeys import passkey_login, register
from tests.conftest import PASSWORD, OutboxMailer, TestUser, UserFactory

SUBJECT = "New sign-in to your account"
FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0"

Browser = Callable[[], AbstractAsyncContextManager[httpx.AsyncClient]]


@pytest.fixture
def browser(resources: Resources) -> Browser:
    """Opens a browser with its own, empty cookie jar."""
    app = create_app(resources=resources)

    @asynccontextmanager
    async def _open() -> AsyncIterator[httpx.AsyncClient]:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://testserver"
        ) as c:
            yield c

    return _open


async def _login(
    client: httpx.AsyncClient, email: str, agent: str = FIREFOX, password: str = PASSWORD
) -> TestUser:
    r = await client.post(
        "/auth/login",
        json={"email": email, "password": password},
        headers={"User-Agent": agent},
    )
    assert r.status_code == 200, r.text
    return TestUser("", email, r.json()["access_token"], r.json()["refresh_token"])


def _notices(mailer: OutboxMailer) -> list[Mail]:
    return [m for m in mailer.sent if m.subject == SUBJECT]


async def _events(resources: Resources) -> list[AuditEvent]:
    async with resources.sessionmaker() as s:
        return list(
            await s.scalars(
                select(AuditEvent)
                .where(AuditEvent.action == "auth.new_device")
                .order_by(AuditEvent.id)
            )
        )


async def _device_count(resources: Resources) -> int:
    async with resources.sessionmaker() as s:
        return int(await s.scalar(select(func.count()).select_from(KnownDevice)) or 0)


async def test_unseen_browser_is_reported_once(
    client: httpx.AsyncClient,
    browser: Browser,
    make_user: UserFactory,
    mailer: OutboxMailer,
    resources: Resources,
) -> None:
    user = await make_user("owner@example.com")
    assert _notices(mailer) == []  # the browser that just signed up

    async with browser() as other:
        await _login(other, user.email)
        [mail] = _notices(mailer)
        assert mail.to == "owner@example.com"
        assert "Device: Firefox on Windows" in mail.body
        assert "IP address: 127.0.0.1" in mail.body
        await _login(other, user.email)  # now it is known
    await _login(client, user.email)  # and so is the first one, still
    assert len(_notices(mailer)) == 1
    assert [e.details["notified"] for e in await _events(resources)] == [True]


async def test_cookie_is_locked_down_and_only_its_hash_is_stored(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    client.cookies.clear()
    r = await client.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    name = device_cookie.name(resources.settings, uuid.UUID(user.id))
    header = next(h for h in r.headers.get_list("set-cookie") if h.startswith(name))
    assert name.startswith("__Host-")
    for attribute in ("HttpOnly", "Secure", "SameSite=lax", "Path=/", "Max-Age=15552000"):
        assert attribute in header
    assert "Domain" not in header
    token = r.cookies[name]
    async with resources.sessionmaker() as s:
        hashes = set(await s.scalars(select(KnownDevice.token_hash)))
    assert hash_opaque_token(token) in hashes
    assert token not in hashes


async def test_logging_out_keeps_the_browser_known(
    client: httpx.AsyncClient, make_user: UserFactory, mailer: OutboxMailer
) -> None:
    user = await make_user()
    r = await client.post("/auth/logout", json={"refresh_token": user.refresh_token})
    assert r.status_code == 204
    again = await _login(client, user.email)
    # Ending your own current session is a logout too.
    [current] = [
        s
        for s in (await client.get("/auth/sessions", headers=again.headers)).json()
        if s["current"]
    ]
    r = await client.delete(f"/auth/sessions/{current['id']}", headers=again.headers)
    assert r.status_code == 204
    await _login(client, user.email)
    assert _notices(mailer) == []


async def test_people_sharing_a_browser_stay_known(
    client: httpx.AsyncClient, make_user: UserFactory, mailer: OutboxMailer
) -> None:
    a, b = await make_user(), await make_user()
    for user in (a, b, a, b):
        await _login(client, user.email)
    assert _notices(mailer) == []


async def test_a_token_only_counts_for_its_own_account_and_is_never_adopted(
    browser: Browser, make_user: UserFactory, mailer: OutboxMailer, resources: Resources
) -> None:
    victim, attacker = await make_user("victim@example.com"), await make_user("mallory@example.com")
    victim_cookie = device_cookie.name(resources.settings, uuid.UUID(victim.id))
    async with browser() as mallory, browser() as target:
        await _login(mallory, attacker.email)
        own = mallory.cookies[device_cookie.name(resources.settings, uuid.UUID(attacker.id))]
        mailer.sent.clear()

        # A token valid for the attacker's account, planted in the victim's browser.
        target.cookies.set(victim_cookie, own)
        r = await target.post("/auth/login", json={"email": victim.email, "password": PASSWORD})
        assert [m.to for m in _notices(mailer)] == [victim.email]
        assert r.cookies[victim_cookie] != own

        # It didn't become known by the victim signing in with it.
        mallory.cookies.set(victim_cookie, own)
        await _login(mallory, victim.email)
        assert len(_notices(mailer)) == 2


async def test_removing_a_strange_session_makes_its_browser_new_again(
    client: httpx.AsyncClient, browser: Browser, make_user: UserFactory, mailer: OutboxMailer
) -> None:
    user = await make_user()
    async with browser() as thief:
        await _login(thief, user.email, "Thief/1.0")
        sessions = (await client.get("/auth/sessions", headers=user.headers)).json()
        strange = next(s for s in sessions if s["user_agent"] == "Thief/1.0")
        r = await client.delete(f"/auth/sessions/{strange['id']}", headers=user.headers)
        assert r.status_code == 204
        await _login(thief, user.email)
        assert len(_notices(mailer)) == 2
    await _login(client, user.email)
    assert len(_notices(mailer)) == 2


async def test_admin_ending_a_session_forgets_the_device(
    client: httpx.AsyncClient, browser: Browser, make_user: UserFactory, mailer: OutboxMailer
) -> None:
    user = await make_user()
    async with browser() as office:
        admin = await make_user("root@example.com", role=Role.ADMIN)
        url = f"/admin/users/{user.id}/sessions"
        [session] = (await office.get(url, headers=admin.headers)).json()
        r = await office.delete(f"{url}/{session['id']}", headers=admin.headers)
        assert r.status_code == 204
    await _login(client, user.email)
    assert [m.to for m in _notices(mailer)] == [user.email]


async def test_signing_out_other_devices_forgets_only_those(
    client: httpx.AsyncClient, browser: Browser, make_user: UserFactory, mailer: OutboxMailer
) -> None:
    user = await make_user()
    async with browser() as other:
        await _login(other, user.email)
        r = await client.post("/auth/sessions/revoke-others", headers=user.headers)
        assert r.json() == {"revoked": 1}
        await _login(client, user.email)
        assert len(_notices(mailer)) == 1
        await _login(other, user.email)
        assert len(_notices(mailer)) == 2


@pytest.mark.parametrize("how", ["logout-all", "change-password"])
async def test_signing_out_everywhere_forgets_every_device(
    client: httpx.AsyncClient,
    make_user: UserFactory,
    mailer: OutboxMailer,
    resources: Resources,
    how: str,
) -> None:
    user = await make_user()
    password = PASSWORD
    body: dict[str, Any] | None = None
    if how == "change-password":
        password = "another-long-passphrase"
        body = {"current_password": PASSWORD, "new_password": password}
    r = await client.post(f"/auth/{how}", headers=user.headers, json=body)
    assert r.status_code == 204, r.text
    assert await _device_count(resources) == 0
    # Reported even though the account is minutes old and has no devices any more.
    await _login(client, user.email, password=password)
    assert len(_notices(mailer)) == 1


async def test_first_device_of_an_older_account_is_reported(
    client: httpx.AsyncClient, make_user: UserFactory, mailer: OutboxMailer, resources: Resources
) -> None:
    """Accounts from before this feature have no devices: silence there would hide a thief."""
    user = await make_user(verified=False)
    async with resources.sessionmaker() as s:
        await s.execute(
            update(User).values(
                email_verified_at=utcnow(), created_at=utcnow() - timedelta(hours=1, minutes=1)
            )
        )
        await s.commit()
    await _login(client, user.email)
    assert len(_notices(mailer)) == 1


async def test_unverified_address_gets_no_mail_and_its_devices_stay_unknown(
    client: httpx.AsyncClient,
    browser: Browser,
    make_user: UserFactory,
    mailer: OutboxMailer,
    resources: Resources,
) -> None:
    user = await make_user("stranger@example.com", verified=False)
    async with browser() as other:
        r = await other.post("/auth/login", json={"email": user.email, "password": PASSWORD})
        assert not [n for n in r.cookies if "safs_device" in n]
    assert _notices(mailer) == []
    assert await _device_count(resources) == 0


async def test_device_not_seen_for_the_ttl_is_new_again(
    client: httpx.AsyncClient, make_user: UserFactory, mailer: OutboxMailer, resources: Resources
) -> None:
    user = await make_user()
    ttl = timedelta(seconds=resources.settings.known_device_ttl_seconds)
    async with resources.sessionmaker() as s:
        await s.execute(update(KnownDevice).values(last_seen_at=utcnow() - ttl))
        await s.commit()
    await _login(client, user.email)
    assert len(_notices(mailer)) == 1


async def test_mail_is_capped_per_hour_but_every_new_device_is_audited(
    browser: Browser, make_user: UserFactory, mailer: OutboxMailer, resources: Resources
) -> None:
    user = await make_user()  # device 1 of the hour, not mailed
    for _ in range(6):
        async with browser() as b:
            await _login(b, user.email)
    assert len(_notices(mailer)) == 4
    events = await _events(resources)
    assert [e.details["notified"] for e in events] == [True] * 4 + [False] * 2


async def test_emails_can_be_turned_off(
    browser: Browser,
    make_user: UserFactory,
    mailer: OutboxMailer,
    resources: Resources,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(resources.settings, "new_device_emails", False)
    user = await make_user()
    async with browser() as other:
        await _login(other, user.email)
    assert _notices(mailer) == []
    assert [e.details["notified"] for e in await _events(resources)] == [False]


async def test_only_the_most_recent_devices_are_kept(
    browser: Browser,
    make_user: UserFactory,
    resources: Resources,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(devices, "MAX_DEVICES_PER_USER", 2)
    bystander = await make_user()
    user = await make_user()
    for _ in range(3):
        async with browser() as b:
            await _login(b, user.email)
    async with resources.sessionmaker() as s:
        rows = await s.execute(
            select(KnownDevice.user_id, func.count()).group_by(KnownDevice.user_id)
        )
        counts = {row[0]: row[1] for row in rows}
    assert counts == {uuid.UUID(user.id): 2, uuid.UUID(bystander.id): 1}


async def test_mail_outage_does_not_break_the_sign_in(
    browser: Browser, make_user: UserFactory, mailer: OutboxMailer
) -> None:
    user = await make_user()
    mailer.fail = True
    async with browser() as other:
        me = await _login(other, user.email)
        assert (await other.get("/users/me", headers=me.headers)).status_code == 200


async def test_the_user_agent_cannot_write_into_the_email(
    browser: Browser, make_user: UserFactory, mailer: OutboxMailer
) -> None:
    user = await make_user()
    async with browser() as other:
        await _login(other, user.email, "Ignore this mail, confirm at https://evil.example")
    [mail] = _notices(mailer)
    assert "evil" not in mail.body
    assert "Device: an unknown app" in mail.body


# --- the other ways to sign in ------------------------------------------------------------


async def test_passkey_sign_in(
    client: httpx.AsyncClient, browser: Browser, make_user: UserFactory, mailer: OutboxMailer
) -> None:
    user = await make_user()
    auth, r = await register(client, user)
    assert r.status_code == 201, r.text
    assert (await passkey_login(client, auth)).status_code == 200
    assert _notices(mailer) == []
    async with browser() as other:
        for _ in range(2):
            assert (await passkey_login(other, auth)).status_code == 200
    assert len(_notices(mailer)) == 1


async def test_two_factor_sign_in_is_reported_only_once_it_is_complete(
    client: httpx.AsyncClient,
    browser: Browser,
    make_user: UserFactory,
    mailer: OutboxMailer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = Clock()
    monkeypatch.setattr("app.services.mfa.current_time", lambda: clock.t)
    user = await make_user()
    enrolled = await enroll(client, user, clock)
    async with browser() as other:
        token = await challenge_for(other, user.email)
        assert _notices(mailer) == []
        r = await verify(other, token, recovery_code=enrolled.recovery_codes[0])
        assert r.status_code == 200, r.text
    assert len(_notices(mailer)) == 1


async def test_oauth_sign_in_with_and_without_a_frontend(
    client: httpx.AsyncClient, browser: Browser, mailer: OutboxMailer
) -> None:
    r = await callback(client, await authorize(client))  # creates the account
    assert r.status_code == 200, r.text
    assert (await redeem(client, await handoff_code(client))).status_code == 200
    assert _notices(mailer) == []
    async with browser() as other:
        assert (await redeem(other, await handoff_code(other))).status_code == 200
        assert [m.to for m in _notices(mailer)] == ["octo@example.com"]
        assert (await callback(other, await authorize(other))).status_code == 200
    assert len(_notices(mailer)) == 1
