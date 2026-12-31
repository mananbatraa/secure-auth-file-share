"""The cookie by which a browser is recognised at its next sign-in.

* One cookie per account, so people sharing a browser don't make each other look new.
* Not a credential: it is only read when a sign-in has already succeeded, and only decides
  whether the owner gets a "new sign-in" email.
* It outlives logging out on purpose. The ``__Host-`` prefix makes the browser refuse a
  copy planted by a sibling subdomain.
"""

from __future__ import annotations

import uuid

from fastapi import Request, Response

from app.core.config import Settings
from app.core.security import hash_opaque_token


def name(settings: Settings, user_id: uuid.UUID) -> str:
    # __Host- requires Secure, so plain-HTTP development goes without it.
    prefix = "__Host-" if settings.cookie_secure else ""
    return f"{prefix}safs_device_{hash_opaque_token(str(user_id))[:16]}"


def read(request: Request, settings: Settings, user_id: uuid.UUID) -> str | None:
    return request.cookies.get(name(settings, user_id))


def remember(response: Response, settings: Settings, user_id: uuid.UUID, token: str) -> None:
    response.set_cookie(
        name(settings, user_id),
        token,
        max_age=settings.known_device_ttl_seconds,
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        # Lax, not Strict: an OAuth callback arrives from the provider's site.
        samesite="lax",
    )
