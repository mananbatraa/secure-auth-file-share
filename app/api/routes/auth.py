from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Body, Query, Request, status
from fastapi.responses import RedirectResponse, Response

from app.api import oauth_cookies, session_cookies
from app.api.deps import (
    AuthServiceDep,
    ClientDep,
    CurrentUser,
    EmailVerificationDep,
    MfaServiceDep,
    OAuthServiceDep,
    PasswordResetDep,
    ResourcesDep,
    SessionDep,
    SettingsDep,
)
from app.core.errors import AppError, Conflict, OAuthDenied, OAuthError, RateLimited
from app.core.security import hash_opaque_token
from app.models import User
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    MfaChallenge,
    OAuthTokenRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
    RefreshRequest,
    RegisterRequest,
    TokenPair,
    UserOut,
    VerifyEmailRequest,
)
from app.services.audit import AuditAction, Outcome
from app.services.auth import AuthService, ClientInfo, IssuedTokens, normalize_email
from app.services.mfa import Challenge, MfaService
from app.services.password_reset import deliver_quietly

router = APIRouter(prefix="/auth", tags=["auth"])


def _pair(tokens: IssuedTokens) -> TokenPair:
    return TokenPair(
        access_token=tokens.access_token,
        refresh_token=tokens.refresh_token,
        expires_in=tokens.access_expires_in,
        refresh_expires_in=tokens.refresh_expires_in,
    )


def _challenge(challenge: Challenge) -> MfaChallenge:
    return MfaChallenge(
        mfa_token=challenge.token,
        expires_in=challenge.expires_in,
        methods=list(challenge.methods),
    )


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(
    body: RegisterRequest, auth: AuthServiceDep, verification: EmailVerificationDep
) -> UserOut:
    user = await auth.register(body.email, body.password)
    # A mail outage must not fail sign-up; the user can ask for a new link later.
    await verification.send_quietly(user)
    return UserOut.model_validate(user)


@router.post("/verify-email", response_model=UserOut)
async def verify_email(body: VerifyEmailRequest, verification: EmailVerificationDep) -> UserOut:
    """Confirm an address with the token from the emailed link. Idempotent."""
    return UserOut.model_validate(await verification.verify(body.token))


@router.post("/verify-email/resend", status_code=status.HTTP_202_ACCEPTED)
async def resend_verification(
    user: CurrentUser, verification: EmailVerificationDep, resources: ResourcesDep
) -> dict[str, str]:
    settings = resources.settings
    if user.email_verified:
        raise Conflict("Email address is already verified")
    # Each resend is an email to a third-party inbox: cap it per account.
    await resources.limiter.enforce(
        f"verify-resend:{user.id}",
        limit=settings.email_verification_resend_limit,
        window_seconds=settings.email_verification_resend_window_seconds,
    )
    await verification.send(user)
    return {"status": "sent"}


@router.post("/password-reset/request", status_code=status.HTTP_202_ACCEPTED)
async def request_password_reset(
    body: PasswordResetRequest,
    reset: PasswordResetDep,
    client: ClientDep,
    resources: ResourcesDep,
    background: BackgroundTasks,
) -> dict[str, str]:
    """Email a reset link if the account exists. The answer is the same either way."""
    settings = resources.settings
    email = normalize_email(body.email)
    # Keyed on the address whether or not it exists, so a 429 reveals nothing either.
    await resources.limiter.enforce(
        f"pwreset:ip:{client.ip_address}",
        limit=settings.password_reset_max_per_ip,
        window_seconds=settings.password_reset_window_seconds,
    )
    await resources.limiter.enforce(
        f"pwreset:email:{hash_opaque_token(email)}",
        limit=settings.password_reset_max_per_email,
        window_seconds=settings.password_reset_window_seconds,
    )
    mail = await reset.request(email)
    if mail is not None:
        # Sent after the response, so response time doesn't reveal the account exists.
        background.add_task(deliver_quietly, resources.mailer, mail)
    return {"status": "accepted"}


@router.post("/password-reset/confirm", status_code=status.HTTP_204_NO_CONTENT)
async def confirm_password_reset(body: PasswordResetConfirm, reset: PasswordResetDep) -> Response:
    """Set a new password with the emailed token. Signs the user out everywhere."""
    await reset.confirm(body.token, body.new_password)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/login", response_model=TokenPair | MfaChallenge)
async def login(
    body: LoginRequest,
    auth: AuthServiceDep,
    mfa: MfaServiceDep,
    client: ClientDep,
    resources: ResourcesDep,
    request: Request,
    response: Response,
) -> TokenPair | MfaChallenge:
    """Sign in. Send ``X-Token-Delivery: cookie`` to get the refresh token as a cookie.

    With two-factor auth on, the answer is an :class:`MfaChallenge` instead of tokens:
    finish at ``POST /auth/mfa/verify``.
    """
    settings = resources.settings
    limiter = resources.limiter
    # Two buckets: per source IP (spraying many accounts) and per account (targeted
    # guessing from many IPs). Every attempt counts; success clears the account bucket.
    email_key = f"login:email:{hash_opaque_token(normalize_email(body.email))}"
    try:
        await limiter.enforce(
            f"login:ip:{client.ip_address}",
            limit=settings.login_max_attempts_per_ip,
            window_seconds=settings.login_window_seconds,
        )
        await limiter.enforce(
            email_key,
            limit=settings.login_max_attempts_per_email,
            window_seconds=settings.login_window_seconds,
        )
    except RateLimited:
        await auth.audit.record_now(
            AuditAction.LOGIN_THROTTLED,
            outcome=Outcome.FAILURE,
            email=normalize_email(body.email),
        )
        raise
    user = await auth.authenticate(body.email, body.password)
    await limiter.reset(email_key)
    if user.mfa_enabled:
        return _challenge(await mfa.issue_challenge(user, method="password"))
    tokens = await auth.complete_login(user, client)
    return session_cookies.deliver(
        tokens, response, settings, cookie=session_cookies.wants_cookie(request)
    )


OptionalRefresh = Annotated[RefreshRequest | None, Body()]


@router.post("/refresh", response_model=TokenPair)
async def refresh(
    auth: AuthServiceDep,
    client: ClientDep,
    resources: ResourcesDep,
    request: Request,
    response: Response,
    body: OptionalRefresh = None,
) -> TokenPair:
    """Rotate a refresh token from the body, or from the cookie with ``X-CSRF-Token``."""
    settings = resources.settings
    raw, from_cookie = session_cookies.refresh_token_from(
        request, body.refresh_token if body else None, settings
    )
    tokens = await auth.rotate(raw, client)
    return session_cookies.deliver(tokens, response, settings, cookie=from_cookie)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    auth: AuthServiceDep,
    resources: ResourcesDep,
    request: Request,
    body: OptionalRefresh = None,
) -> Response:
    settings = resources.settings
    raw, from_cookie = session_cookies.refresh_token_from(
        request, body.refresh_token if body else None, settings
    )
    await auth.logout(raw)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    if from_cookie:
        session_cookies.clear(response, settings)
    return response


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
async def logout_all(user: CurrentUser, auth: AuthServiceDep) -> Response:
    await auth.revoke_all_sessions(user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/change-password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(
    body: ChangePasswordRequest, user: CurrentUser, auth: AuthServiceDep
) -> Response:
    await auth.change_password(user, body.current_password, body.new_password)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/oauth/{provider}/authorize", status_code=status.HTTP_302_FOUND)
async def oauth_authorize(
    provider: str,
    oauth: OAuthServiceDep,
    settings: SettingsDep,
    redirect_uri: Annotated[str | None, Query(max_length=2048)] = None,
    code_challenge: Annotated[str | None, Query(max_length=128)] = None,
    code_challenge_method: Annotated[str | None, Query(max_length=16)] = None,
    state: Annotated[str | None, Query(max_length=512)] = None,
) -> RedirectResponse:
    """Send the browser to the provider.

    Without parameters the callback answers with JSON. A frontend passes ``redirect_uri``
    (one of ``OAUTH_FRONTEND_REDIRECT_URIS``), a PKCE ``code_challenge`` with
    ``code_challenge_method=S256``, and optionally its own ``state``; the browser then
    comes back to that page with a one-time ``code`` for ``POST /auth/oauth/token``.
    """
    frontend = oauth.frontend_return(
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        state=state,
    )
    start = await oauth.start(provider, frontend)
    response = RedirectResponse(start.url, status_code=status.HTTP_302_FOUND)
    oauth_cookies.bind(response, settings, state=start.state, binding=start.binding)
    return response


async def _oauth_sign_in(
    user: User, provider: str, auth: AuthService, mfa: MfaService, client: ClientInfo
) -> IssuedTokens | MfaChallenge:
    if user.mfa_enabled:
        # The provider vouches for the first factor only; the second one still applies.
        return _challenge(await mfa.issue_challenge(user, method=f"oauth:{provider}"))
    return await auth.complete_login(
        user, client, action=AuditAction.OAUTH_LOGIN, details={"provider": provider}
    )


@router.get(
    "/oauth/{provider}/callback",
    response_model=TokenPair | MfaChallenge,
    responses={302: {"description": "Back to the frontend, with `code` or `error`"}},
)
async def oauth_callback(
    provider: str,
    state: Annotated[str, Query(min_length=1, max_length=256)],
    oauth: OAuthServiceDep,
    session: SessionDep,
    auth: AuthServiceDep,
    mfa: MfaServiceDep,
    client: ClientDep,
    settings: SettingsDep,
    request: Request,
    response: Response,
    code: Annotated[str | None, Query(min_length=1, max_length=2048)] = None,
    error: Annotated[str | None, Query(max_length=256)] = None,
) -> TokenPair | MfaChallenge | RedirectResponse:
    """Where the provider sends the browser back, with ``code`` or (declined) ``error``."""
    pending = await oauth.consume_state(
        provider, state, oauth_cookies.read(request, settings, state), auth.audit
    )
    frontend = pending.frontend
    try:
        if code is None or error is not None:
            raise (
                OAuthDenied()
                if error == "access_denied"
                else OAuthError("The provider did not complete the sign-in")
            )
        identity = await oauth.exchange_code(provider, code, pending.verifier)
        user = await oauth.resolve_user(session, identity, auth.audit)
        if frontend is not None:
            target = frontend.url(code=await oauth.issue_handoff(user, provider, frontend))
    except AppError as exc:
        if frontend is None:
            raise
        # A person is looking at this tab: show them the app, not a JSON error.
        target = frontend.url(error=exc.code)
    if frontend is not None:
        redirect = RedirectResponse(target, status_code=status.HTTP_302_FOUND)
        oauth_cookies.clear(redirect, settings, state)
        return redirect
    oauth_cookies.clear(response, settings, state)
    result = await _oauth_sign_in(user, provider, auth, mfa, client)
    return result if isinstance(result, MfaChallenge) else _pair(result)


@router.post("/oauth/token", response_model=TokenPair | MfaChallenge)
async def oauth_token(
    body: OAuthTokenRequest,
    oauth: OAuthServiceDep,
    session: SessionDep,
    auth: AuthServiceDep,
    mfa: MfaServiceDep,
    client: ClientDep,
    settings: SettingsDep,
    request: Request,
    response: Response,
) -> TokenPair | MfaChallenge:
    """Exchange the code from the callback redirect. Same answers as ``/auth/login``,
    including ``X-Token-Delivery: cookie`` and the two-factor challenge."""
    user, provider = await oauth.redeem_handoff(session, body.code, body.code_verifier, auth.audit)
    result = await _oauth_sign_in(user, provider, auth, mfa, client)
    if isinstance(result, MfaChallenge):
        return result
    return session_cookies.deliver(
        result, response, settings, cookie=session_cookies.wants_cookie(request)
    )
