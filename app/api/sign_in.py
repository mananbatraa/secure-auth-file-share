"""The last step of every way to sign in: open the session, check the device, tell the owner."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import BackgroundTasks, Depends, Request, Response

from app.api import device_cookie
from app.api.deps import AuthServiceDep, ClientDep, ResourcesDep
from app.models import User
from app.services.audit import AuditAction
from app.services.auth import IssuedTokens
from app.services.mailer import deliver_quietly


class SignIn:
    def __init__(
        self,
        auth: AuthServiceDep,
        client: ClientDep,
        resources: ResourcesDep,
        request: Request,
        response: Response,
        background: BackgroundTasks,
    ) -> None:
        self.auth = auth
        self.client = client
        self.resources = resources
        self.request = request
        self.response = response
        self.background = background

    async def complete(
        self,
        user: User,
        *,
        action: AuditAction = AuditAction.LOGIN,
        details: dict[str, Any] | None = None,
    ) -> IssuedTokens:
        settings = self.resources.settings
        tokens, device = await self.auth.complete_login(
            user,
            self.client,
            action=action,
            details=details,
            device_token=device_cookie.read(self.request, settings, user.id),
        )
        if device.token is not None:
            device_cookie.remember(self.response, settings, user.id, device.token)
        if device.notice is not None:
            # After the response: a slow or broken mail server must not hold up a sign-in.
            self.background.add_task(
                deliver_quietly,
                self.resources.mailer,
                device.notice,
                failure_event="new_device_email_failed",
            )
        return tokens


SignInDep = Annotated[SignIn, Depends(SignIn)]
