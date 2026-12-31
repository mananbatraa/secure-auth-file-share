"""OAuth from a browser: the sign-in is tied to the browser that started it, and a
frontend gets its tokens through a one-time code instead of the redirect URL."""

from __future__ import annotations

import asyncio
import base64
import hashlib
from collections.abc import AsyncIterator, Callable
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import respx
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import func, select, update

from app.main import create_app
from app.models import User
from app.resources import Resources
from tests.api.test_audit import events
from tests.api.test_mfa import Clock, enroll, verify
from tests.api.test_oauth import GITHUB_TOKEN_URL, mock_github
from tests.conftest import UserFactory

DONE = "https://app.example.com/oauth/done"
VERIFIER = "v" * 43
CALLBACK = "/auth/oauth/github/callback"


def challenge(verifier: str = VERIFIER) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def frontend_params(**overrides: str | None) -> dict[str, str]:
    params: dict[str, str | None] = {
        "redirect_uri": DONE,
        "code_challenge": challenge(),
        "code_challenge_method": "S256",
        "state": "from the app/?&=",
        **overrides,
    }
    return {k: v for k, v in params.items() if v is not None}


@pytest.fixture
async def other_browser(resources: Resources) -> AsyncIterator[httpx.AsyncClient]:
    """Same API, separate cookie jar."""
    transport = httpx.ASGITransport(app=create_app(resources=resources))
    async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as c:
        yield c


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr("app.services.mfa.current_time", lambda: c.t)
    return c


async def authorize(client: httpx.AsyncClient, params: dict[str, str] | None = None) -> str:
    """Start a sign-in and return the provider-facing ``state``."""
    r = await client.get("/auth/oauth/github/authorize", params=params or {})
    assert r.status_code == 302, r.text
    return parse_qs(urlsplit(r.headers["location"]).query)["state"][0]


async def callback(client: httpx.AsyncClient, state: str, **params: str) -> httpx.Response:
    with respx.mock(assert_all_called=False) as router:
        mock_github(router)
        return await client.get(CALLBACK, params={"state": state, **(params or {"code": "abc"})})


def landed(r: httpx.Response) -> dict[str, str]:
    """The query the frontend page is opened with."""
    assert r.status_code == 302, r.text
    location = r.headers["location"]
    assert location.startswith(DONE + "?")
    return {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}


async def handoff_code(client: httpx.AsyncClient) -> str:
    return landed(await callback(client, await authorize(client, frontend_params())))["code"]


async def redeem(
    client: httpx.AsyncClient, code: str, verifier: str = VERIFIER, **headers: str
) -> httpx.Response:
    return await client.post(
        "/auth/oauth/token", json={"code": code, "code_verifier": verifier}, headers=headers
    )


# --- the browser that starts a sign-in is the one that finishes it ------------------------
async def test_authorize_sets_a_host_only_lax_cookie(client: httpx.AsyncClient) -> None:
    r = await client.get("/auth/oauth/github/authorize")
    cookie: SimpleCookie = SimpleCookie()
    cookie.load(r.headers["set-cookie"])
    ((name, morsel),) = cookie.items()
    assert name.startswith("__Host-safs_oauth_")
    assert morsel["httponly"] is True
    assert morsel["secure"] is True
    assert morsel["samesite"] == "lax"  # Strict would be dropped on the way back
    assert (morsel["path"], morsel["domain"]) == ("/", "")
    assert int(morsel["max-age"]) == 600
    # The provider sees the state, so the cookie must not be derivable from it.
    assert morsel.value not in r.headers["location"]


async def test_plain_http_development_drops_the_host_prefix(
    client: httpx.AsyncClient, resources: Resources
) -> None:
    resources.settings = resources.settings.model_copy(update={"cookie_secure": False})
    state = await authorize(client)
    assert [c.name.startswith("safs_oauth_") for c in client.cookies.jar] == [True]
    assert (await callback(client, state)).status_code == 200


async def test_a_callback_link_from_an_attacker_does_not_sign_the_victim_in(
    client: httpx.AsyncClient, other_browser: httpx.AsyncClient, resources: Resources
) -> None:
    """Login CSRF: the attacker approves with their own account, the victim opens the link."""
    state = await authorize(other_browser)
    r = await callback(client, state)
    assert r.status_code == 400
    assert "access_token" not in r.text
    [event] = await events(resources, "auth.oauth_failed")
    assert event.outcome == "failure"
    assert event.details == {"provider": "github", "reason": "browser_mismatch"}
    async with resources.sessionmaker() as s:
        assert await s.scalar(select(func.count()).select_from(User)) == 0
    # The attempt burned the state, so the attacker can't finish it either.
    assert (await callback(other_browser, state)).status_code == 400


async def test_a_cookie_from_another_sign_in_does_not_help(
    client: httpx.AsyncClient, other_browser: httpx.AsyncClient
) -> None:
    await authorize(client)  # the victim has a sign-in of their own under way
    assert (await callback(client, await authorize(other_browser))).status_code == 400


async def test_a_mismatched_browser_is_not_sent_to_the_frontend(
    client: httpx.AsyncClient, other_browser: httpx.AsyncClient
) -> None:
    r = await callback(client, await authorize(other_browser, frontend_params()))
    assert r.status_code == 400
    assert "location" not in r.headers


async def test_two_tabs_can_sign_in_at_the_same_time(client: httpx.AsyncClient) -> None:
    first, second = await authorize(client), await authorize(client)
    assert (await callback(client, first)).status_code == 200
    assert (await callback(client, second)).status_code == 200
    # Each callback cleaned up its cookie; only the browser's device cookie stays.
    [left] = client.cookies.jar
    assert left.name.startswith("__Host-safs_device_")


# --- /authorize parameters ----------------------------------------------------------------
@pytest.mark.parametrize(
    "overrides",
    [
        {"redirect_uri": "https://evil.example/done"},
        {"redirect_uri": DONE + "/../steal"},
        {"redirect_uri": DONE + "?next=//evil.example"},
        {"redirect_uri": "https://app.example.com.evil.io/oauth/done"},
        {"redirect_uri": None},
        {"redirect_uri": None, "state": None, "code_challenge_method": None},
        {"code_challenge": None},
        {"code_challenge": "too-short"},
        {"code_challenge": "+" * 43},
        {"code_challenge_method": "plain"},
        {"code_challenge_method": None},
    ],
)
async def test_bad_frontend_parameters_are_refused_before_any_redirect(
    client: httpx.AsyncClient, overrides: dict[str, str | None]
) -> None:
    r = await client.get("/auth/oauth/github/authorize", params=frontend_params(**overrides))
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_failed"
    assert "location" not in r.headers


# --- code handoff -------------------------------------------------------------------------
async def test_frontend_sign_in_end_to_end(client: httpx.AsyncClient, resources: Resources) -> None:
    r = await callback(client, await authorize(client, frontend_params()))
    query = landed(r)
    assert set(query) == {"code", "state"}  # no tokens in the URL
    assert query["state"] == "from the app/?&="
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer"
    # Not signed in until the code is redeemed.
    assert await events(resources, "auth.oauth_login") == []

    tokens = await redeem(client, query["code"])
    assert tokens.status_code == 200, tokens.text
    me = await client.get(
        "/users/me", headers={"Authorization": f"Bearer {tokens.json()['access_token']}"}
    )
    assert me.json()["email"] == "octo@example.com"
    [event] = await events(resources, "auth.oauth_login")
    assert event.details == {"provider": "github"}


async def test_the_frontend_state_is_optional(client: httpx.AsyncClient) -> None:
    r = await callback(client, await authorize(client, frontend_params(state=None)))
    assert set(landed(r)) == {"code"}


async def test_cookie_delivery_works_for_oauth(client: httpx.AsyncClient) -> None:
    r = await redeem(client, await handoff_code(client), **{"X-Token-Delivery": "cookie"})
    assert r.json()["refresh_token"] is None
    refreshed = await client.post("/auth/refresh", headers={"X-CSRF-Token": r.json()["csrf_token"]})
    assert refreshed.status_code == 200


async def test_codes_are_stored_hashed_and_expire(
    client: httpx.AsyncClient, resources: Resources
) -> None:
    code = await handoff_code(client)
    [key] = [k async for k in resources.redis.scan_iter("oauth:handoff:*")]
    assert code not in key
    assert code not in str(await resources.redis.get(key))
    assert 0 < await resources.redis.ttl(key) <= 60


async def test_concurrent_redemptions_let_exactly_one_through(client: httpx.AsyncClient) -> None:
    code = await handoff_code(client)
    results = await asyncio.gather(*(redeem(client, code) for _ in range(5)))
    assert sorted(r.status_code for r in results) == [200, 400, 400, 400, 400]


async def test_a_leaked_code_is_useless_and_burned_without_the_verifier(
    client: httpx.AsyncClient, resources: Resources
) -> None:
    code = await handoff_code(client)
    r = await redeem(client, code, "w" * 43)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_oauth_code"
    assert (await redeem(client, code)).status_code == 400  # one guess per code
    [event] = await events(resources, "auth.oauth_failed")
    assert event.details == {"provider": "github", "reason": "bad_code_verifier"}


async def test_unknown_code_is_refused(client: httpx.AsyncClient) -> None:
    r = await redeem(client, "x" * 43)
    assert r.json()["error"]["code"] == "invalid_oauth_code"


@pytest.mark.parametrize(
    "change", [{"is_active": False}, {"token_version": User.token_version + 1}]
)
async def test_a_code_dies_with_deactivation_or_logout_everywhere(
    client: httpx.AsyncClient, resources: Resources, change: dict[str, Any]
) -> None:
    code = await handoff_code(client)
    async with resources.sessionmaker() as s:
        await s.execute(update(User).values(**change))
        await s.commit()
    assert (await redeem(client, code)).status_code == 400
    [event] = await events(resources, "auth.oauth_failed")
    assert event.details["reason"] == "stale_sign_in"


async def test_a_code_dies_with_its_account(
    client: httpx.AsyncClient, resources: Resources
) -> None:
    code = await handoff_code(client)
    async with resources.sessionmaker() as s:
        await s.delete(await s.scalar(select(User)))
        await s.commit()
    assert (await redeem(client, code)).status_code == 400


async def test_the_second_factor_still_applies(
    client: httpx.AsyncClient, make_user: UserFactory, clock: Clock, resources: Resources
) -> None:
    enrolled = await enroll(client, await make_user("octo@example.com"), clock)
    r = await redeem(client, await handoff_code(client))
    assert r.json()["mfa_required"] is True
    assert "access_token" not in r.json()
    done = await verify(client, r.json()["mfa_token"], code=enrolled.code(clock))
    assert done.status_code == 200
    [event] = await events(resources, "auth.oauth_login")
    assert event.details == {"mfa": "totp", "provider": "github"}


# --- when the sign-in does not work out ---------------------------------------------------
@pytest.mark.parametrize(
    ("error", "code"), [("access_denied", "access_denied"), ("server_error", "oauth_error")]
)
async def test_provider_errors_reach_the_frontend(
    client: httpx.AsyncClient, error: str, code: str
) -> None:
    r = await callback(client, await authorize(client, frontend_params()), error=error)
    assert landed(r) == {"error": code, "state": "from the app/?&="}
    assert not list(client.cookies.jar)


async def test_declining_without_a_frontend_is_a_json_error(client: httpx.AsyncClient) -> None:
    r = await callback(client, await authorize(client), error="access_denied")
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "access_denied"


async def test_a_disabled_account_lands_on_the_frontend_with_an_error(
    client: httpx.AsyncClient, make_user: UserFactory, resources: Resources
) -> None:
    await make_user("octo@example.com")
    async with resources.sessionmaker() as s:
        await s.execute(update(User).values(is_active=False))
        await s.commit()
    r = await callback(client, await authorize(client, frontend_params()))
    assert landed(r)["error"] == "permission_denied"


@pytest.mark.parametrize(
    "respond",
    [
        lambda route: route.respond(text="<html>oops</html>"),
        lambda route: route.respond(json=["not", "an", "object"]),
        lambda route: route.mock(side_effect=httpx.ConnectTimeout("slow")),
    ],
)
async def test_a_broken_provider_is_an_oauth_error_not_a_500(
    client: httpx.AsyncClient, respond: Callable[[respx.Route], object]
) -> None:
    state = await authorize(client, frontend_params())
    with respx.mock as router:
        respond(router.post(GITHUB_TOKEN_URL))
        r = await client.get(CALLBACK, params={"code": "abc", "state": state})
    assert landed(r)["error"] == "oauth_error"


async def test_redis_outage_is_a_503(
    client: httpx.AsyncClient, resources: Resources, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def down(*_: object, **__: object) -> None:
        raise RedisConnectionError("down")

    monkeypatch.setattr(resources.redis, "set", down)
    monkeypatch.setattr(resources.redis, "getdel", down)
    assert (await client.get("/auth/oauth/github/authorize")).status_code == 503
    assert (await redeem(client, "x" * 43)).status_code == 503
