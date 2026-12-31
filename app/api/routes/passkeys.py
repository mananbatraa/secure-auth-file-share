"""Passkey (WebAuthn) endpoints: registration, passwordless sign-in, management."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Request, status
from fastapi.responses import Response

from app.api import session_cookies
from app.api.deps import (
    ClientDep,
    CurrentUser,
    PasskeyServiceDep,
    SettingsDep,
)
from app.api.sign_in import SignInDep
from app.schemas.auth import (
    PasskeyCeremony,
    PasskeyLoginRequest,
    PasskeyOut,
    PasskeyRegisterOptionsRequest,
    PasskeyRegisterRequest,
    PasskeyRename,
    TokenPair,
)

router = APIRouter(prefix="/auth/passkeys", tags=["passkeys"])


@router.get("", response_model=list[PasskeyOut])
async def list_passkeys(user: CurrentUser, passkeys: PasskeyServiceDep) -> list[PasskeyOut]:
    return [PasskeyOut.model_validate(p) for p in await passkeys.list_for(user)]


@router.post("/register/options", response_model=PasskeyCeremony)
async def registration_options(
    body: PasskeyRegisterOptionsRequest, user: CurrentUser, passkeys: PasskeyServiceDep
) -> PasskeyCeremony:
    """Start adding a passkey: options for ``navigator.credentials.create()``.

    Needs the password when the account has one, and a verified email address.
    """
    ceremony = await passkeys.begin_registration(user, body.password)
    return PasskeyCeremony(ceremony_id=ceremony.ceremony_id, public_key=ceremony.public_key)


@router.post("/register/verify", response_model=PasskeyOut, status_code=status.HTTP_201_CREATED)
async def register_passkey(
    body: PasskeyRegisterRequest, user: CurrentUser, passkeys: PasskeyServiceDep
) -> PasskeyOut:
    """Finish adding a passkey with the browser's answer. One attempt per ceremony."""
    row = await passkeys.finish_registration(user, body.ceremony_id, body.credential, body.name)
    return PasskeyOut.model_validate(row)


@router.patch("/{passkey_id}", response_model=PasskeyOut)
async def rename_passkey(
    passkey_id: uuid.UUID, body: PasskeyRename, user: CurrentUser, passkeys: PasskeyServiceDep
) -> PasskeyOut:
    return PasskeyOut.model_validate(await passkeys.rename(user, passkey_id, body.name))


@router.delete("/{passkey_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_passkey(
    passkey_id: uuid.UUID, user: CurrentUser, passkeys: PasskeyServiceDep
) -> Response:
    await passkeys.remove(user, passkey_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/login/options", response_model=PasskeyCeremony)
async def login_options(passkeys: PasskeyServiceDep, client: ClientDep) -> PasskeyCeremony:
    """Start a passwordless sign-in: options for ``navigator.credentials.get()``.

    No email is sent: the browser offers the passkeys it has for this site.
    """
    ceremony = await passkeys.begin_login(client.ip_address)
    return PasskeyCeremony(ceremony_id=ceremony.ceremony_id, public_key=ceremony.public_key)


@router.post("/login/verify", response_model=TokenPair)
async def login_with_passkey(
    body: PasskeyLoginRequest,
    passkeys: PasskeyServiceDep,
    sign_in: SignInDep,
    client: ClientDep,
    settings: SettingsDep,
    request: Request,
    response: Response,
) -> TokenPair:
    """Finish a passwordless sign-in. Honours ``X-Token-Delivery: cookie``.

    A passkey with user verification is multi-factor on its own, so accounts with TOTP
    get tokens here directly, with no second step.
    """
    user, passkey = await passkeys.finish_login(
        body.ceremony_id, body.credential, client.ip_address
    )
    tokens = await sign_in.complete(
        user, details={"method": "passkey", "passkey_id": str(passkey.id)}
    )
    return session_cookies.deliver(
        tokens, response, settings, cookie=session_cookies.wants_cookie(request)
    )
