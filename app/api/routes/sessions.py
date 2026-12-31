"""Signed-in sessions (devices): list them and sign one, or all others, out.

A session is a refresh-token family. Access tokens carry its id (``sid``), and the auth
dependency checks the family is still live, so ending a session also ends its access
tokens immediately rather than when they expire.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import Response

from app.api.deps import (
    AccessClaimsDep,
    AuthServiceDep,
    CurrentUser,
    SessionDep,
    require_permission,
)
from app.core.errors import Conflict, NotFound
from app.core.rbac import Permission
from app.models import User
from app.schemas.auth import SessionOut, SessionsRevoked
from app.services.auth import ActiveSession

router = APIRouter(tags=["sessions"])


def _out(s: ActiveSession, current: uuid.UUID | None = None) -> SessionOut:
    return SessionOut.model_validate(s).model_copy(update={"current": s.id == current})


@router.get("/auth/sessions", response_model=list[SessionOut])
async def list_my_sessions(
    user: CurrentUser, claims: AccessClaimsDep, auth: AuthServiceDep
) -> list[SessionOut]:
    """Your signed-in devices, most recently active first; ``current`` marks this one."""
    return [_out(s, claims.session_id) for s in await auth.list_sessions(user.id)]


@router.post("/auth/sessions/revoke-others", response_model=SessionsRevoked)
async def revoke_other_sessions(
    user: CurrentUser, claims: AccessClaimsDep, auth: AuthServiceDep
) -> SessionsRevoked:
    """Sign out everywhere except here."""
    if claims.session_id is None:
        raise Conflict("This access token predates session tracking; sign in again")
    return SessionsRevoked(revoked=await auth.revoke_other_sessions(user, claims.session_id))


@router.delete("/auth/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_my_session(
    session_id: uuid.UUID, user: CurrentUser, claims: AccessClaimsDep, auth: AuthServiceDep
) -> Response:
    """Sign one device out (this one included: that is a logout by access token)."""
    await auth.revoke_session(
        user.id, session_id, actor_id=user.id, forget_device=session_id != claims.session_id
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/admin/users/{user_id}/sessions",
    response_model=list[SessionOut],
    dependencies=[Depends(require_permission(Permission.USERS_READ))],
)
async def list_user_sessions(
    user_id: uuid.UUID, session: SessionDep, auth: AuthServiceDep
) -> list[SessionOut]:
    if await session.get(User, user_id) is None:
        raise NotFound("User not found")
    return [_out(s) for s in await auth.list_sessions(user_id)]


@router.delete(
    "/admin/users/{user_id}/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT
)
async def revoke_user_session(
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    auth: AuthServiceDep,
    admin: Annotated[User, Depends(require_permission(Permission.USERS_MANAGE))],
) -> Response:
    """End one of a user's sessions (a lost laptop, a suspicious sign-in). Audited."""
    await auth.revoke_session(user_id, session_id, actor_id=admin.id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
