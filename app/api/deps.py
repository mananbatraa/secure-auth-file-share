from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import EmailNotVerified, InvalidToken, NotAuthenticated, PermissionDenied
from app.core.rbac import Permission, has_permission
from app.core.security import AccessClaims, decode_access_token
from app.models import RefreshToken, User
from app.resources import Resources
from app.services.audit import AuditLog
from app.services.auth import AuthService, ClientInfo
from app.services.email_verification import EmailVerificationService
from app.services.files import FileService
from app.services.mfa import MfaService
from app.services.oauth import OAuthService
from app.services.passkeys import PasskeyService
from app.services.password_reset import PasswordResetService

_bearer = HTTPBearer(auto_error=False)


def get_resources(request: Request) -> Resources:
    resources: Resources = request.app.state.resources
    return resources


ResourcesDep = Annotated[Resources, Depends(get_resources)]


def get_settings_dep(resources: ResourcesDep) -> Settings:
    return resources.settings


SettingsDep = Annotated[Settings, Depends(get_settings_dep)]


async def get_session(resources: ResourcesDep) -> AsyncIterator[AsyncSession]:
    async with resources.sessionmaker() as session:
        yield session


SessionDep = Annotated[AsyncSession, Depends(get_session)]


def client_info(request: Request, settings: SettingsDep) -> ClientInfo:
    ip = request.client.host if request.client else None
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            ip = forwarded.split(",")[0].strip()
    return ClientInfo(ip_address=ip, user_agent=request.headers.get("user-agent"))


ClientDep = Annotated[ClientInfo, Depends(client_info)]


def get_audit_log(session: SessionDep, client: ClientDep) -> AuditLog:
    return AuditLog(session, ip_address=client.ip_address, user_agent=client.user_agent)


AuditLogDep = Annotated[AuditLog, Depends(get_audit_log)]


def get_auth_service(session: SessionDep, settings: SettingsDep, audit: AuditLogDep) -> AuthService:
    return AuthService(session, settings, audit)


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]


def get_email_verification(
    session: SessionDep, resources: ResourcesDep, audit: AuditLogDep
) -> EmailVerificationService:
    return EmailVerificationService(session, resources.settings, resources.mailer, audit)


EmailVerificationDep = Annotated[EmailVerificationService, Depends(get_email_verification)]


def get_password_reset(auth: AuthServiceDep, settings: SettingsDep) -> PasswordResetService:
    return PasswordResetService(auth, settings)


PasswordResetDep = Annotated[PasswordResetService, Depends(get_password_reset)]


def get_mfa_service(session: SessionDep, resources: ResourcesDep, audit: AuditLogDep) -> MfaService:
    return MfaService(session, resources.settings, resources.redis, resources.limiter, audit)


MfaServiceDep = Annotated[MfaService, Depends(get_mfa_service)]


def get_passkey_service(
    session: SessionDep, resources: ResourcesDep, audit: AuditLogDep
) -> PasskeyService:
    return PasskeyService(session, resources.settings, resources.redis, resources.limiter, audit)


PasskeyServiceDep = Annotated[PasskeyService, Depends(get_passkey_service)]


def get_file_service(
    session: SessionDep, resources: ResourcesDep, audit: AuditLogDep
) -> FileService:
    return FileService(session, resources.storage, resources.settings, audit)


FileServiceDep = Annotated[FileService, Depends(get_file_service)]


def get_oauth_service(resources: ResourcesDep) -> OAuthService:
    return OAuthService(resources.settings, resources.redis, resources.http)


OAuthServiceDep = Annotated[OAuthService, Depends(get_oauth_service)]


async def get_access_claims(
    settings: SettingsDep,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> AccessClaims:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise NotAuthenticated()
    return decode_access_token(settings, credentials.credentials)


AccessClaimsDep = Annotated[AccessClaims, Depends(get_access_claims)]


async def get_current_user(session: SessionDep, claims: AccessClaimsDep) -> User:
    if claims.session_id is None:
        user = await session.get(User, claims.user_id)
        session_live = True
    else:
        # One round trip: the user plus "is this token's session still signed in?".
        # A session is live while any token of its family is unrevoked; logout, a
        # per-device sign-out and refresh-token reuse detection all revoke the family.
        live = (
            select(RefreshToken.id)
            .where(
                RefreshToken.family_id == claims.session_id,
                RefreshToken.user_id == claims.user_id,
                RefreshToken.revoked_at.is_(None),
            )
            .exists()
        )
        row = (await session.execute(select(User, live).where(User.id == claims.user_id))).first()
        user, session_live = (row[0], bool(row[1])) if row is not None else (None, False)
    # token_version makes logout-everywhere / role changes take effect immediately,
    # instead of waiting for outstanding access tokens to expire.
    if (
        user is None
        or not session_live
        or not user.is_active
        or user.token_version != claims.token_version
    ):
        raise InvalidToken()
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


async def get_verified_user(user: CurrentUser, settings: SettingsDep) -> User:
    """The current user, who must have verified their email (when that is required)."""
    if settings.require_verified_email and not user.email_verified:
        raise EmailNotVerified()
    return user


# For actions that put content into the system or send it out: uploads and sharing.
VerifiedUser = Annotated[User, Depends(get_verified_user)]


def require_permission(permission: Permission) -> Callable[[User], Awaitable[User]]:
    async def _check(user: CurrentUser) -> User:
        if not has_permission(user.role, permission):
            raise PermissionDenied()
        return user

    return _check
