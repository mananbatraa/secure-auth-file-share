"""Passkeys (WebAuthn): registration, passwordless sign-in, management.

Every ceremony is two requests. ``*/options`` creates a random challenge, stores it in
Redis under a random *ceremony id* and returns the options for
``navigator.credentials.create()``/``get()``; ``*/verify`` takes the ceremony id plus the
browser's answer. Guarantees:

* a challenge is single use: ``GETDEL`` takes it out before anything is checked, so a
  replayed or second answer to one challenge always fails, even under concurrency;
* a registration ceremony is bound to the account that started it;
* the browser checks the origin against the relying party id and the server checks
  both again (``WEBAUTHN_RP_ID``/``WEBAUTHN_ORIGINS``), so a passkey cannot be phished
  by a look-alike domain;
* user verification (PIN or biometric) is required, so a passkey sign-in is itself
  multi-factor (possession plus inherence/knowledge) and skips the TOTP step;
* a passkey can also answer the *second* step after a password or OAuth sign-in on an
  account with two-factor auth on (:meth:`PasskeyService.begin_second_factor`). That
  ceremony is bound to the account, lists only its passkeys, and asks for user
  verification without requiring it: the password was the knowledge factor, so a plain
  security key (possession) is enough, as with a TOTP code;
* a signature counter that fails to increase (a cloned authenticator) is refused and
  audited; synced passkeys that always report 0 are fine;
* sign-in throttling is per source IP, so it can't be used to lock out an account.
"""

from __future__ import annotations

import json
import secrets
import uuid
from dataclasses import dataclass
from typing import Any, NoReturn

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import (
    bytes_to_base64url,
    options_to_json_dict,
    parse_authentication_credential_json,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticationCredential,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.core.config import Settings
from app.core.errors import (
    Conflict,
    EmailNotVerified,
    InvalidCredentials,
    InvalidPasskey,
    NotFound,
    PasskeyRegistrationFailed,
    ServiceUnavailable,
)
from app.core.security import utcnow, verify_password
from app.models import User, WebAuthnCredential
from app.services.audit import AuditAction, AuditLog, Outcome
from app.services.rate_limit import SlidingWindowLimiter

log = structlog.get_logger(__name__)

_KNOWN_TRANSPORTS = {t.value for t in AuthenticatorTransport}


@dataclass(frozen=True, slots=True)
class Ceremony:
    ceremony_id: str
    public_key: dict[str, Any]  # PublicKeyCredential*OptionsJSON


class PasskeyRejected(Exception):
    """An assertion failed a check; ``reason`` goes into the audit row."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class _Pending:
    challenge: bytes
    user_id: uuid.UUID | None


class PasskeyService:
    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        redis: Redis,
        limiter: SlidingWindowLimiter,
        audit: AuditLog,
    ) -> None:
        self.session = session
        self.settings = settings
        self.redis = redis
        self.limiter = limiter
        self.audit = audit

    # --- management ---------------------------------------------------------------------
    async def list_for(self, user: User) -> list[WebAuthnCredential]:
        rows = await self.session.scalars(
            select(WebAuthnCredential)
            .where(WebAuthnCredential.user_id == user.id)
            .order_by(WebAuthnCredential.created_at, WebAuthnCredential.id)
        )
        return list(rows)

    async def remove(self, user: User, passkey_id: uuid.UUID) -> None:
        row = await self.session.get(WebAuthnCredential, passkey_id)
        if row is None or row.user_id != user.id:
            raise NotFound("Passkey not found")
        await self.session.delete(row)
        self.audit.record(
            AuditAction.PASSKEY_REMOVED,
            actor_id=user.id,
            target_type="passkey",
            target_id=row.id,
            name=row.name,
        )
        await self.session.commit()

    async def rename(self, user: User, passkey_id: uuid.UUID, name: str) -> WebAuthnCredential:
        row = await self.session.get(WebAuthnCredential, passkey_id)
        if row is None or row.user_id != user.id:
            raise NotFound("Passkey not found")
        row.name = name
        await self.session.commit()
        return row

    # --- registration -------------------------------------------------------------------
    async def begin_registration(self, user: User, password: str | None) -> Ceremony:
        """Options for ``navigator.credentials.create()``.

        Like TOTP setup, needs a verified address (no passkey on an account someone
        pre-registered with a victim's email) and the password when the account has one
        (a stolen access token alone can't plant the thief's passkey).
        """
        if not user.email_verified:
            raise EmailNotVerified("Verify your email address before adding a passkey")
        await self.limiter.enforce(
            f"passkey-setup:{user.id}",
            limit=self.settings.mfa_max_attempts,
            window_seconds=self.settings.mfa_window_seconds,
        )
        if user.hashed_password is not None and (
            not password or not verify_password(password, user.hashed_password)
        ):
            await self.audit.record_now(
                AuditAction.PASSKEY_REGISTERED,
                outcome=Outcome.FAILURE,
                actor_id=user.id,
                target_type="user",
                target_id=user.id,
                reason="bad_password",
            )
            raise InvalidCredentials()
        existing = await self.list_for(user)
        if len(existing) >= self.settings.webauthn_max_credentials:
            raise Conflict(
                f"An account can have at most {self.settings.webauthn_max_credentials} passkeys"
            )
        options = generate_registration_options(
            rp_id=self.settings.webauthn_rp_id,
            rp_name=self.settings.webauthn_rp_name,
            user_id=user.id.bytes,  # opaque handle, no personal data
            user_name=user.email,
            user_display_name=user.email,
            timeout=self.settings.webauthn_challenge_ttl_seconds * 1000,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            # The browser refuses to create a second passkey on the same authenticator.
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=c.credential_id) for c in existing
            ],
        )
        ceremony_id = await self._store("reg", options.challenge, user.id)
        return Ceremony(ceremony_id, options_to_json_dict(options))

    async def finish_registration(
        self, user: User, ceremony_id: str, credential: dict[str, Any], name: str | None
    ) -> WebAuthnCredential:
        pending = await self._take("reg", ceremony_id)
        if pending is None or pending.user_id != user.id:
            await self._registration_failed(user, "unknown_ceremony")
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=pending.challenge,
                expected_rp_id=self.settings.webauthn_rp_id,
                expected_origin=self.settings.webauthn_origins,
                require_user_verification=True,
            )
        except WebAuthnException as exc:
            log.info("passkey_registration_rejected", user_id=str(user.id), error=str(exc))
            await self._registration_failed(user, "invalid_attestation")
        taken = await self.session.scalar(
            select(WebAuthnCredential.id).where(
                WebAuthnCredential.credential_id == verified.credential_id
            )
        )
        if taken is not None:
            raise Conflict("This passkey is already registered")
        transports = credential.get("response", {}).get("transports") or []
        row = WebAuthnCredential(
            id=uuid.uuid4(),
            user_id=user.id,
            credential_id=verified.credential_id,
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
            transports=sorted(
                {t for t in transports if isinstance(t, str) and t in _KNOWN_TRANSPORTS}
            ),
            aaguid=verified.aaguid,
            device_type=verified.credential_device_type.value,
            backed_up=verified.credential_backed_up,
            name=name or "Passkey",
        )
        self.session.add(row)
        self.audit.record(
            AuditAction.PASSKEY_REGISTERED,
            actor_id=user.id,
            target_type="passkey",
            target_id=row.id,
            device_type=row.device_type,
        )
        await self.session.commit()
        log.info("passkey_registered", user_id=str(user.id), passkey_id=str(row.id))
        return row

    # --- sign-in ------------------------------------------------------------------------
    async def begin_login(self, ip_address: str | None) -> Ceremony:
        """Options for ``navigator.credentials.get()`` with discoverable credentials:
        no email is asked for, so nothing here reveals whether an account exists."""
        await self._throttle_ip(ip_address)
        options = generate_authentication_options(
            rp_id=self.settings.webauthn_rp_id,
            timeout=self.settings.webauthn_challenge_ttl_seconds * 1000,
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        ceremony_id = await self._store("auth", options.challenge, None)
        return Ceremony(ceremony_id, options_to_json_dict(options))

    async def finish_login(
        self, ceremony_id: str, credential: dict[str, Any], ip_address: str | None
    ) -> tuple[User, WebAuthnCredential]:
        """Check the assertion. The caller issues tokens and commits (the sign-count
        update and the login audit row commit together)."""
        await self._throttle_ip(ip_address)
        pending = await self._take("auth", ceremony_id)
        if pending is None:
            await self._login_failed("unknown_ceremony")
        try:
            parsed = parse_authentication_credential_json(credential)
        except WebAuthnException:
            await self._login_failed("malformed_credential")
        row = await self.session.scalar(
            select(WebAuthnCredential)
            .where(WebAuthnCredential.credential_id == parsed.raw_id)
            .with_for_update()
        )
        if row is None:
            await self._login_failed("unknown_credential")
        user = await self.session.get(User, row.user_id)
        if user is None or not user.is_active:  # pragma: no branch - FK cascade
            await self._login_failed("inactive_user", user_id=row.user_id)
        try:
            self._check_assertion(
                user, row, parsed, pending.challenge, require_user_verification=True
            )
        except PasskeyRejected as exc:
            await self._login_failed(exc.reason, user_id=user.id)
        await self.limiter.reset(self._ip_key(ip_address))
        return user, row

    # --- second factor ------------------------------------------------------------------
    async def begin_second_factor(self, user: User) -> Ceremony:
        """Options for ``navigator.credentials.get()`` answering the second sign-in step.

        The caller has already checked the challenge token, so ``user`` is known: the
        options list that account's passkeys (``allowCredentials``), so security keys
        that are not discoverable work too, and the ceremony is bound to the account.
        """
        passkeys = await self.list_for(user)
        if not passkeys:
            raise Conflict("This account has no passkeys")
        options = generate_authentication_options(
            rp_id=self.settings.webauthn_rp_id,
            timeout=self.settings.webauthn_challenge_ttl_seconds * 1000,
            allow_credentials=[
                PublicKeyCredentialDescriptor(
                    id=p.credential_id,
                    transports=[AuthenticatorTransport(t) for t in p.transports],
                )
                for p in passkeys
            ],
            user_verification=UserVerificationRequirement.PREFERRED,
        )
        ceremony_id = await self._store("mfa", options.challenge, user.id)
        return Ceremony(ceremony_id, options_to_json_dict(options))

    async def verify_second_factor(
        self, user: User, ceremony_id: str, credential: dict[str, Any]
    ) -> WebAuthnCredential:
        """Check a second-step assertion for ``user``, whose row the caller has locked.

        Raises :class:`PasskeyRejected`; the caller audits it as a failed second factor
        and throttles attempts with the other second-factor guesses. The sign-count
        update commits with the caller's login.
        """
        pending = await self._take("mfa", ceremony_id)
        if pending is None or pending.user_id != user.id:
            raise PasskeyRejected("unknown_ceremony")
        try:
            parsed = parse_authentication_credential_json(credential)
        except WebAuthnException as exc:
            raise PasskeyRejected("malformed_credential") from exc
        row = await self.session.scalar(
            select(WebAuthnCredential)
            .where(
                WebAuthnCredential.credential_id == parsed.raw_id,
                WebAuthnCredential.user_id == user.id,  # another account's key: unknown
            )
            .with_for_update()
        )
        if row is None:
            raise PasskeyRejected("unknown_credential")
        self._check_assertion(user, row, parsed, pending.challenge, require_user_verification=False)
        return row

    # --- internals ----------------------------------------------------------------------
    def _check_assertion(
        self,
        user: User,
        row: WebAuthnCredential,
        parsed: AuthenticationCredential,
        challenge: bytes,
        *,
        require_user_verification: bool,
    ) -> None:
        """Verify the signature, origin, rp id and counter; on success move the stored
        counter forward (staged in the session)."""
        user_handle = parsed.response.user_handle
        if user_handle is not None and user_handle != user.id.bytes:
            raise PasskeyRejected("user_handle_mismatch")
        try:
            verified = verify_authentication_response(
                credential=parsed,
                expected_challenge=challenge,
                expected_rp_id=self.settings.webauthn_rp_id,
                expected_origin=self.settings.webauthn_origins,
                credential_public_key=row.public_key,
                # Checked below, after the signature, so only a genuine assertion can
                # raise the cloned-authenticator alarm.
                credential_current_sign_count=0,
                require_user_verification=require_user_verification,
            )
        except WebAuthnException as exc:
            log.info("passkey_assertion_rejected", user_id=str(user.id), error=str(exc))
            raise PasskeyRejected("invalid_assertion") from exc
        new_count = verified.new_sign_count
        if (new_count > 0 or row.sign_count > 0) and new_count <= row.sign_count:
            log.warning(
                "passkey_sign_count_regressed",
                user_id=str(user.id),
                passkey_id=str(row.id),
                stored=row.sign_count,
                received=new_count,
            )
            raise PasskeyRejected("sign_count_regressed")
        row.sign_count = new_count
        row.backed_up = verified.credential_backed_up
        row.last_used_at = utcnow()

    def _ip_key(self, ip_address: str | None) -> str:
        return f"passkey-login:ip:{ip_address or 'unknown'}"

    async def _throttle_ip(self, ip_address: str | None) -> None:
        await self.limiter.enforce(
            self._ip_key(ip_address),
            limit=self.settings.login_max_attempts_per_ip,
            window_seconds=self.settings.login_window_seconds,
        )

    @staticmethod
    def _key(kind: str, ceremony_id: str) -> str:
        return f"webauthn:{kind}:{ceremony_id}"

    async def _store(self, kind: str, challenge: bytes, user_id: uuid.UUID | None) -> str:
        ceremony_id = secrets.token_urlsafe(24)
        value = json.dumps(
            {
                "challenge": bytes_to_base64url(challenge),
                "user_id": str(user_id) if user_id else None,
            }
        )
        try:
            await self.redis.set(
                self._key(kind, ceremony_id),
                value,
                ex=self.settings.webauthn_challenge_ttl_seconds,
            )
        except RedisError as exc:
            raise ServiceUnavailable("Passkeys temporarily unavailable") from exc
        return ceremony_id

    async def _take(self, kind: str, ceremony_id: str) -> _Pending | None:
        try:
            raw = await self.redis.getdel(self._key(kind, ceremony_id))
        except RedisError as exc:
            raise ServiceUnavailable("Passkeys temporarily unavailable") from exc
        if raw is None:
            return None
        data = json.loads(raw)
        return _Pending(
            challenge=base64url_to_bytes(data["challenge"]),
            user_id=uuid.UUID(data["user_id"]) if data["user_id"] else None,
        )

    async def _registration_failed(self, user: User, reason: str) -> NoReturn:
        await self.audit.record_now(
            AuditAction.PASSKEY_REGISTERED,
            outcome=Outcome.FAILURE,
            actor_id=user.id,
            target_type="user",
            target_id=user.id,
            reason=reason,
        )
        raise PasskeyRegistrationFailed()

    async def _login_failed(self, reason: str, *, user_id: uuid.UUID | None = None) -> NoReturn:
        await self.audit.record_now(  # rolls back staged work and the row lock
            AuditAction.PASSKEY_LOGIN_FAILED,
            outcome=Outcome.FAILURE,
            actor_id=user_id,
            target_type="user" if user_id else None,
            target_id=user_id,
            reason=reason,
        )
        raise InvalidPasskey()
