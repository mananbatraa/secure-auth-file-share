"""Signed-in sessions: listing devices, signing one or all others out, admin view.

The point of the feature is that ending a session ends its *access* tokens at once
(they carry the session id), not just its refresh token.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import httpx
from sqlalchemy import select, update

from app.core.rbac import Role
from app.core.security import create_access_token, utcnow
from app.models import AuditEvent, RefreshToken, User
from app.resources import Resources
from tests.conftest import PASSWORD, TestUser, UserFactory


async def _login(client: httpx.AsyncClient, email: str, agent: str) -> TestUser:
    r = await client.post(
        "/auth/login",
        json={"email": email, "password": PASSWORD},
        headers={"User-Agent": agent},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    return TestUser("", email, body["access_token"], body["refresh_token"])


async def _sessions(client: httpx.AsyncClient, user: TestUser) -> list[dict[str, object]]:
    r = await client.get("/auth/sessions", headers=user.headers)
    assert r.status_code == 200, r.text
    sessions: list[dict[str, object]] = r.json()
    return sessions


async def _me(client: httpx.AsyncClient, user: TestUser) -> int:
    return (await client.get("/users/me", headers=user.headers)).status_code


async def _events(resources: Resources, action: str) -> list[AuditEvent]:
    async with resources.sessionmaker() as s:
        return list(
            await s.scalars(
                select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.id)
            )
        )


async def test_lists_each_device_and_marks_the_current_one(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    first = await make_user("devices@example.com")
    laptop = await _login(client, first.email, "Laptop/1.0")
    phone = await _login(client, first.email, "Phone/2.0")

    sessions = await _sessions(client, phone)
    assert len(sessions) == 3
    # Most recently active first.
    assert [s["user_agent"] for s in sessions[:2]] == ["Phone/2.0", "Laptop/1.0"]
    assert [s["current"] for s in sessions] == [True, False, False]
    assert sessions[0]["ip_address"] == "127.0.0.1"
    assert len({s["id"] for s in sessions}) == 3

    from_laptop = await _sessions(client, laptop)
    assert [s["current"] for s in from_laptop] == [False, True, False]


async def test_refresh_keeps_the_session_and_updates_last_activity(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    user = await make_user()
    [before] = await _sessions(client, user)
    r = await client.post(
        "/auth/refresh",
        json={"refresh_token": user.refresh_token},
        headers={"User-Agent": "Renamed/3.0"},
    )
    assert r.status_code == 200
    rotated = TestUser(user.id, user.email, r.json()["access_token"], r.json()["refresh_token"])

    [after] = await _sessions(client, rotated)
    assert after["id"] == before["id"]
    assert after["current"] is True
    assert after["signed_in_at"] == before["signed_in_at"]
    assert str(after["last_refreshed_at"]) > str(before["last_refreshed_at"])
    assert after["user_agent"] == "Renamed/3.0"
    # The previous access token belongs to the same, still live session.
    assert await _me(client, user) == 200


async def test_signing_a_device_out_kills_its_access_and_refresh_tokens_now(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    me = await make_user("victim@example.com")
    stolen = await _login(client, me.email, "Unknown/9.9")
    assert await _me(client, stolen) == 200

    target = next(s for s in await _sessions(client, me) if s["user_agent"] == "Unknown/9.9")
    r = await client.delete(f"/auth/sessions/{target['id']}", headers=me.headers)
    assert r.status_code == 204

    # Its access token is dead immediately, long before it would expire.
    r = await client.get("/users/me", headers=stolen.headers)
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "invalid_token"
    r = await client.post("/auth/refresh", json={"refresh_token": stolen.refresh_token})
    assert r.status_code == 401
    # This device is untouched.
    assert await _me(client, me) == 200
    assert [s["id"] for s in await _sessions(client, me)] != [target["id"]]
    assert len(await _sessions(client, me)) == 1

    [event] = await _events(resources, "auth.session_revoked")
    assert event.target_id == target["id"]
    assert event.actor_id == uuid.UUID(me.id)
    assert event.details["by_admin"] is False

    # Idempotent: signing it out again is fine.
    r = await client.delete(f"/auth/sessions/{target['id']}", headers=me.headers)
    assert r.status_code == 204


async def test_signing_out_the_current_session_ends_it(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    user = await make_user()
    [current] = await _sessions(client, user)
    r = await client.delete(f"/auth/sessions/{current['id']}", headers=user.headers)
    assert r.status_code == 204
    assert await _me(client, user) == 401


async def test_cannot_see_or_end_another_users_session(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    alice = await make_user("alice@example.com")
    mallory = await make_user("mallory@example.com")
    [alice_session] = await _sessions(client, alice)

    r = await client.delete(f"/auth/sessions/{alice_session['id']}", headers=mallory.headers)
    assert r.status_code == 404
    r = await client.delete(f"/auth/sessions/{uuid.uuid4()}", headers=mallory.headers)
    assert r.status_code == 404
    assert await _me(client, alice) == 200
    assert {s["id"] for s in await _sessions(client, mallory)}.isdisjoint({alice_session["id"]})


async def test_revoke_others_keeps_only_this_device(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    here = await make_user("many@example.com")
    others = [await _login(client, here.email, f"Device/{i}") for i in range(3)]

    r = await client.post("/auth/sessions/revoke-others", headers=here.headers)
    assert r.status_code == 200
    assert r.json() == {"revoked": 3}

    [left] = await _sessions(client, here)
    assert left["current"] is True
    for other in others:
        assert await _me(client, other) == 401
    assert await _me(client, here) == 200

    [event] = await _events(resources, "auth.sessions_revoked_others")
    assert event.details["count"] == 3
    assert event.details["kept"] == left["id"]

    r = await client.post("/auth/sessions/revoke-others", headers=here.headers)
    assert r.json() == {"revoked": 0}


async def test_logout_by_refresh_token_also_ends_that_sessions_access_token(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    user = await make_user()
    other = await _login(client, user.email, "Other/1.0")
    r = await client.post("/auth/logout", json={"refresh_token": user.refresh_token})
    assert r.status_code == 204
    assert await _me(client, user) == 401
    assert await _me(client, other) == 200


async def test_refresh_reuse_detection_also_kills_the_thiefs_access_token(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    user = await make_user()
    # The thief rotates a stolen refresh token first and gets a fresh access token...
    r = await client.post("/auth/refresh", json={"refresh_token": user.refresh_token})
    thief = TestUser(user.id, user.email, r.json()["access_token"], r.json()["refresh_token"])
    assert await _me(client, thief) == 200
    # ...then the real user's client presents the same (now used) token: reuse detected.
    r = await client.post("/auth/refresh", json={"refresh_token": user.refresh_token})
    assert r.json()["error"]["code"] == "refresh_token_reused"
    # Before sessions were tracked, the thief's access token lived on until it expired.
    assert await _me(client, thief) == 401


async def test_expired_and_ended_sessions_are_not_listed(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    stale = await _login(client, user.email, "Stale/1.0")
    gone = await _login(client, user.email, "Gone/1.0")
    await client.post("/auth/logout", json={"refresh_token": gone.refresh_token})
    async with resources.sessionmaker() as s:
        await s.execute(
            update(RefreshToken)
            .where(RefreshToken.user_agent == "Stale/1.0")
            .values(expires_at=utcnow() - timedelta(seconds=1))
        )
        await s.commit()
    sessions = await _sessions(client, user)
    assert [s["current"] for s in sessions] == [True]
    # An expired session's access token runs out on its own schedule (minutes).
    assert await _me(client, stale) == 200


async def test_admin_can_list_and_end_a_users_sessions(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    admin = await make_user("admin@example.com", role=Role.ADMIN)
    user = await make_user("lost-laptop@example.com")
    laptop = await _login(client, user.email, "Laptop/1.0")

    r = await client.get(f"/admin/users/{user.id}/sessions", headers=admin.headers)
    assert r.status_code == 200
    sessions = r.json()
    assert len(sessions) == 2
    assert not any(s["current"] for s in sessions)
    target = next(s for s in sessions if s["user_agent"] == "Laptop/1.0")

    r = await client.delete(
        f"/admin/users/{user.id}/sessions/{target['id']}", headers=admin.headers
    )
    assert r.status_code == 204
    assert await _me(client, laptop) == 401
    assert await _me(client, user) == 200

    [event] = await _events(resources, "auth.session_revoked")
    assert event.actor_id == uuid.UUID(admin.id)
    assert event.details == {"user_id": user.id, "by_admin": True}

    # The session id must belong to the user named in the path.
    [admin_session] = await _sessions(client, admin)
    r = await client.delete(
        f"/admin/users/{user.id}/sessions/{admin_session['id']}", headers=admin.headers
    )
    assert r.status_code == 404
    r = await client.get(f"/admin/users/{uuid.uuid4()}/sessions", headers=admin.headers)
    assert r.status_code == 404


async def test_members_cannot_use_the_admin_session_endpoints(
    client: httpx.AsyncClient, make_user: UserFactory
) -> None:
    member = await make_user()
    victim = await make_user()
    [victim_session] = await _sessions(client, victim)
    r = await client.get(f"/admin/users/{victim.id}/sessions", headers=member.headers)
    assert r.status_code == 403
    r = await client.delete(
        f"/admin/users/{victim.id}/sessions/{victim_session['id']}", headers=member.headers
    )
    assert r.status_code == 403
    assert await _me(client, victim) == 200


async def test_access_tokens_from_before_session_tracking_still_work(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    user = await make_user()
    async with resources.sessionmaker() as s:
        row = await s.get(User, uuid.UUID(user.id))
        assert row is not None
        legacy, _ = create_access_token(
            resources.settings,
            user_id=row.id,
            role=row.role.value,
            token_version=row.token_version,
        )
    headers = {"Authorization": f"Bearer {legacy}"}
    assert (await client.get("/users/me", headers=headers)).status_code == 200
    r = await client.get("/auth/sessions", headers=headers)
    assert [s["current"] for s in r.json()] == [False]
    # "Everywhere but here" needs to know where "here" is.
    r = await client.post("/auth/sessions/revoke-others", headers=headers)
    assert r.status_code == 409
    # logout-all (token_version) still ends them.
    assert (await client.post("/auth/logout-all", headers=user.headers)).status_code == 204
    assert (await client.get("/users/me", headers=headers)).status_code == 401


async def test_a_forged_session_id_is_refused(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    # Only reachable with the signing key, but the check must not trust the claim blindly:
    # a session id that belongs to someone else (or no one) is not live for this user.
    alice = await make_user()
    bob = await make_user()
    [bob_session] = await _sessions(client, bob)
    async with resources.sessionmaker() as s:
        row = await s.get(User, uuid.UUID(alice.id))
        assert row is not None
        for sid in (uuid.UUID(str(bob_session["id"])), uuid.uuid4()):
            token, _ = create_access_token(
                resources.settings,
                user_id=row.id,
                role=row.role.value,
                token_version=row.token_version,
                session_id=sid,
            )
            r = await client.get("/users/me", headers={"Authorization": f"Bearer {token}"})
            assert r.status_code == 401
