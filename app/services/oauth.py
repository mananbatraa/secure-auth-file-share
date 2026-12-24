"""OAuth 2.0 authorization-code login (GitHub, Google) with state + PKCE.

State and the PKCE verifier live in Redis for a few minutes and are consumed with GETDEL,
so a callback can be completed exactly once, and only by the browser that started the
sign-in (see :mod:`app.api.oauth_cookies`).

A frontend can have the browser sent back to one of its pages. Tokens never travel in that
URL: the page gets a one-time code and trades it at ``POST /auth/oauth/token``, proving
with its own PKCE verifier that it is the page that started the sign-in. A code that leaks
through history, logs or a shared link is useless without the verifier.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import uuid
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import (
    InvalidOAuthCode,
    NotFound,
    OAuthError,
    PermissionDenied,
    ServiceUnavailable,
    ValidationFailed,
)
from app.core.security import hash_opaque_token, new_opaque_token, utcnow
from app.models import OAuthAccount, RefreshToken, User
from app.services.audit import AuditAction, AuditLog, Outcome
from app.services.auth import normalize_email
from app.services.mfa import clear_mfa

log = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class ProviderConfig:
    name: str
    authorize_url: str
    token_url: str
    scopes: tuple[str, ...]


PROVIDERS: dict[str, ProviderConfig] = {
    "github": ProviderConfig(
        name="github",
        authorize_url="https://github.com/login/oauth/authorize",
        token_url="https://github.com/login/oauth/access_token",  # noqa: S106
        scopes=("read:user", "user:email"),
    ),
    "google": ProviderConfig(
        name="google",
        authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
        token_url="https://oauth2.googleapis.com/token",  # noqa: S106
        scopes=("openid", "email", "profile"),
    ),
}


@dataclass(frozen=True, slots=True)
class OAuthIdentity:
    provider: str
    account_id: str
    email: str
    email_verified: bool


@dataclass(frozen=True, slots=True)
class FrontendReturn:
    """Where the browser goes after the callback, as asked for at ``/authorize``."""

    redirect_uri: str
    code_challenge: str
    state: str | None = None  # the frontend's own value, echoed back

    def url(self, **params: str) -> str:
        if self.state is not None:
            params["state"] = self.state
        return f"{self.redirect_uri}?{urlencode(params)}"


@dataclass(frozen=True, slots=True)
class AuthorizationStart:
    url: str
    state: str
    binding: str  # secret for the browser's cookie


@dataclass(frozen=True, slots=True)
class PendingSignIn:
    """A sign-in taken out of Redis by its callback; it can't be taken twice."""

    verifier: str
    frontend: FrontendReturn | None


_S256_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class OAuthService:
    def __init__(self, settings: Settings, redis: Redis, http: httpx.AsyncClient) -> None:
        self.settings = settings
        self.redis = redis
        self.http = http

    def _credentials(self, provider: str) -> tuple[ProviderConfig, str, str]:
        cfg = PROVIDERS.get(provider)
        if cfg is None:
            raise NotFound(f"Unknown OAuth provider '{provider}'")
        client_id = getattr(self.settings, f"{provider}_client_id")
        secret = getattr(self.settings, f"{provider}_client_secret")
        if not client_id or secret is None:
            raise NotFound(f"OAuth provider '{provider}' is not configured")
        return cfg, client_id, secret.get_secret_value()

    def redirect_uri(self, provider: str) -> str:
        base = self.settings.oauth_redirect_base_url.rstrip("/")
        return f"{base}/auth/oauth/{provider}/callback"

    def frontend_return(
        self,
        *,
        redirect_uri: str | None,
        code_challenge: str | None,
        code_challenge_method: str | None,
        state: str | None,
    ) -> FrontendReturn | None:
        """Validate what a frontend asked for. ``None``: answer the callback with JSON.

        The page must be listed exactly in ``OAUTH_FRONTEND_REDIRECT_URIS``; prefix or
        host matching is how open redirects and code leaks happen.
        """
        if redirect_uri is None:
            if code_challenge is not None or code_challenge_method is not None or state is not None:
                raise ValidationFailed("code_challenge and state need a redirect_uri")
            return None
        if redirect_uri not in self.settings.oauth_frontend_redirect_uris:
            raise ValidationFailed("redirect_uri is not allowed")
        if code_challenge is None or not _S256_CHALLENGE.fullmatch(code_challenge):
            raise ValidationFailed("code_challenge must be a base64url SHA-256 digest")
        if code_challenge_method != "S256":
            raise ValidationFailed("code_challenge_method must be S256")
        return FrontendReturn(redirect_uri, code_challenge, state)

    async def start(
        self, provider: str, frontend: FrontendReturn | None = None
    ) -> AuthorizationStart:
        cfg, client_id, _ = self._credentials(provider)
        state = new_opaque_token(24)
        verifier = new_opaque_token(48)
        binding = new_opaque_token(24)
        await self._put(
            f"oauth:state:{state}",
            {
                "provider": provider,
                "verifier": verifier,
                "binding": hash_opaque_token(binding),
                "frontend": asdict(frontend) if frontend else None,
            },
            ttl=self.settings.oauth_state_ttl_seconds,
        )
        params = {
            "client_id": client_id,
            "redirect_uri": self.redirect_uri(provider),
            "response_type": "code",
            "scope": " ".join(cfg.scopes),
            "state": state,
            "code_challenge": _pkce_challenge(verifier),
            "code_challenge_method": "S256",
        }
        if provider == "google":
            params["prompt"] = "select_account"
        return AuthorizationStart(f"{cfg.authorize_url}?{urlencode(params)}", state, binding)

    async def _put(self, key: str, value: dict[str, Any], *, ttl: int) -> None:
        try:
            await self.redis.set(key, json.dumps(value), ex=ttl)
        except RedisError as exc:
            raise ServiceUnavailable("OAuth sign-in temporarily unavailable") from exc

    async def _take(self, key: str) -> dict[str, Any] | None:
        """Read and delete in one step, so concurrent callers can't both get it."""
        try:
            raw = await self.redis.getdel(key)
        except RedisError as exc:
            raise ServiceUnavailable("OAuth sign-in temporarily unavailable") from exc
        if raw is None:
            return None
        data: dict[str, Any] = json.loads(raw)
        return data

    async def consume_state(
        self, provider: str, state: str, binding: str | None, audit: AuditLog
    ) -> PendingSignIn:
        """Take the pending sign-in, if this is the browser that started it.

        Failures raise (a plain 400) and never redirect: until this passes, the request
        is not known to belong to the page named in the stored sign-in.
        """
        data = await self._take(f"oauth:state:{state}")
        if data is None:
            raise OAuthError("Invalid or expired OAuth state")
        if data["provider"] != provider:
            raise OAuthError("OAuth state does not match provider")
        if not hmac.compare_digest(hash_opaque_token(binding or ""), data.get("binding", "")):
            await audit.record_now(
                AuditAction.OAUTH_FAILED,
                outcome=Outcome.FAILURE,
                provider=provider,
                reason="browser_mismatch",
            )
            raise OAuthError("This sign-in was started in a different browser; start again")
        frontend = data["frontend"]
        return PendingSignIn(data["verifier"], FrontendReturn(**frontend) if frontend else None)

    async def issue_handoff(self, user: User, provider: str, frontend: FrontendReturn) -> str:
        """A one-time code standing for "this user just signed in with this provider"."""
        code = new_opaque_token(32)
        await self._put(
            f"oauth:handoff:{hash_opaque_token(code)}",
            {
                "user_id": str(user.id),
                "token_version": user.token_version,
                "provider": provider,
                "code_challenge": frontend.code_challenge,
            },
            ttl=self.settings.oauth_handoff_ttl_seconds,
        )
        return code

    async def redeem_handoff(
        self, session: AsyncSession, code: str, code_verifier: str, audit: AuditLog
    ) -> tuple[User, str]:
        """Return ``(user, provider)``. Any attempt uses the code up, right or wrong."""
        data = await self._take(f"oauth:handoff:{hash_opaque_token(code)}")
        if data is None:
            raise InvalidOAuthCode()
        user = await session.get(User, uuid.UUID(data["user_id"]))
        reason = None
        if not hmac.compare_digest(_pkce_challenge(code_verifier), data["code_challenge"]):
            reason = "bad_code_verifier"
        elif user is None or not user.is_active or user.token_version != data["token_version"]:
            # Deactivated, or signed out everywhere, since the callback.
            reason = "stale_sign_in"
        if user is None or reason is not None:
            await audit.record_now(
                AuditAction.OAUTH_FAILED,
                outcome=Outcome.FAILURE,
                target_type="user",
                target_id=data["user_id"],
                provider=data["provider"],
                reason=reason,
            )
            raise InvalidOAuthCode()
        return user, str(data["provider"])

    async def exchange_code(self, provider: str, code: str, verifier: str) -> OAuthIdentity:
        cfg, client_id, client_secret = self._credentials(provider)
        try:
            resp = await self.http.post(
                cfg.token_url,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.redirect_uri(provider),
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "code_verifier": verifier,
                },
                headers={"Accept": "application/json"},
            )
            resp.raise_for_status()
            token = resp.json().get("access_token")
            if not token:
                raise OAuthError("Provider did not return an access token")
            if provider == "github":
                return await self._github_identity(token)
            return await self._google_identity(token)
        except httpx.HTTPError as exc:
            log.warning("oauth_provider_error", provider=provider, error=str(exc))
            raise OAuthError("OAuth provider request failed") from exc
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            log.warning("oauth_provider_bad_response", provider=provider, error=repr(exc))
            raise OAuthError("OAuth provider sent an unexpected response") from exc

    async def _get_json(self, url: str, token: str) -> Any:
        resp = await self.http.get(
            url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}
        )
        resp.raise_for_status()
        return resp.json()

    async def _github_identity(self, token: str) -> OAuthIdentity:
        profile = await self._get_json("https://api.github.com/user", token)
        emails = await self._get_json("https://api.github.com/user/emails", token)
        primary = next(
            (e for e in emails if e.get("primary") and e.get("verified")),
            next((e for e in emails if e.get("verified")), None),
        )
        if primary is None:
            raise OAuthError("GitHub account has no verified email")
        return OAuthIdentity("github", str(profile["id"]), primary["email"], True)

    async def _google_identity(self, token: str) -> OAuthIdentity:
        info = await self._get_json("https://openidconnect.googleapis.com/v1/userinfo", token)
        return OAuthIdentity(
            "google", str(info["sub"]), info["email"], bool(info.get("email_verified"))
        )

    async def resolve_user(
        self, session: AsyncSession, identity: OAuthIdentity, audit: AuditLog | None = None
    ) -> User:
        """Find the linked user, link by verified email, or create a new account.

        A provider-verified email also verifies the local account. Linking to an existing
        account whose email was never verified is the classic *pre-account-takeover*
        setup (an attacker registers the victim's address with a password and waits for
        the victim to sign in with Google), so that unproven password is removed and its
        sessions revoked before the link is made.
        """
        audit = audit or AuditLog(session)
        link = await session.scalar(
            select(OAuthAccount).where(
                OAuthAccount.provider == identity.provider,
                OAuthAccount.provider_account_id == identity.account_id,
            )
        )
        if link is not None:
            user = await session.get(User, link.user_id)
            if user is None or not user.is_active:
                raise PermissionDenied("Account is disabled")
            if (
                not user.email_verified
                and identity.email_verified
                and normalize_email(identity.email) == user.email
            ):
                user.email_verified_at = utcnow()
                await session.commit()
            return user

        if not identity.email_verified:
            # Linking on an unverified email would let anyone claim an existing account.
            raise OAuthError("Email address is not verified with the provider")
        email = normalize_email(identity.email)
        user = await session.scalar(select(User).where(User.email == email))
        if user is None:
            user = User(email=email, hashed_password=None, email_verified_at=utcnow())
            session.add(user)
            await session.flush()
        elif not user.is_active:
            raise PermissionDenied("Account is disabled")
        elif not user.email_verified:
            if user.hashed_password is not None:
                user.hashed_password = None
                user.token_version += 1
                await session.execute(
                    update(RefreshToken)
                    .where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
                    .values(revoked_at=utcnow())
                )
                # Enrolment needs a verified address, so this is belt and braces: no
                # factor the pre-registrant set up may survive the takeover.
                await clear_mfa(session, user)
                audit.record(
                    AuditAction.UNVERIFIED_PASSWORD_REMOVED,
                    actor_id=user.id,
                    target_type="user",
                    target_id=user.id,
                    provider=identity.provider,
                )
                log.warning("unverified_password_removed", user_id=str(user.id))
            user.email_verified_at = utcnow()
        session.add(
            OAuthAccount(
                user_id=user.id,
                provider=identity.provider,
                provider_account_id=identity.account_id,
            )
        )
        try:
            await session.commit()
        except IntegrityError as exc:  # concurrent first login for the same identity
            await session.rollback()
            raise OAuthError("Please retry the sign-in") from exc
        log.info("oauth_account_linked", provider=identity.provider, user_id=str(user.id))
        return user
