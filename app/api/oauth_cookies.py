"""The cookie that ties an OAuth sign-in to the browser that started it.

``state`` alone only proves that *someone* started a sign-in here. Without this cookie an
attacker can start one, approve it with their own GitHub account, and get a victim to open
the resulting callback URL: the victim ends up signed in to the attacker's account and
uploads files into it (login CSRF, RFC 6749 section 10.12).

* ``SameSite=Lax``, not ``Strict``: the callback is a top-level navigation coming from the
  provider's site, which ``Strict`` would strip the cookie from.
* One cookie per sign-in, named after its ``state``, so two tabs don't break each other.
* The ``__Host-`` prefix makes the browser refuse a copy planted by a sibling subdomain.
"""

from __future__ import annotations

from fastapi import Request, Response

from app.core.config import Settings
from app.core.security import hash_opaque_token


def _name(settings: Settings, state: str) -> str:
    # __Host- requires Secure, so plain-HTTP development goes without it.
    prefix = "__Host-" if settings.cookie_secure else ""
    return f"{prefix}safs_oauth_{hash_opaque_token(state)[:16]}"


def bind(response: Response, settings: Settings, *, state: str, binding: str) -> None:
    response.set_cookie(
        _name(settings, state),
        binding,
        max_age=settings.oauth_state_ttl_seconds,
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite="lax",
    )


def read(request: Request, settings: Settings, state: str) -> str | None:
    return request.cookies.get(_name(settings, state))


def clear(response: Response, settings: Settings, state: str) -> None:
    response.delete_cookie(
        _name(settings, state),
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite="lax",
    )
