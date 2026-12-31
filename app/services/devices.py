"""Known devices: tell someone when their account is used from a browser it hasn't seen.

A device is recognised by a random token it was given at an earlier sign-in (see
:mod:`app.api.device_cookie`), not by its IP address or user agent: whoever stole a
password can copy a user agent and share a network, but not guess 256 random bits. The
token proves nothing on its own. It never helps anyone sign in; it only keeps the email
from being sent.

A sign-in from an unknown device is audited and emailed, except:

* on an account whose address was never verified, which would let anybody send mail to a
  stranger by registering their address. Such sign-ins aren't remembered either, so a
  squatter's browser is not "known" once the real owner turns up;
* for the first device of a brand-new account, which is the person who just signed up;
* past ``new_device_email_limit`` mails per hour. By then the owner has been told.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, delete, exists, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import hash_opaque_token, new_opaque_token, utcnow
from app.models import KnownDevice, RefreshToken, User
from app.services.audit import AuditAction, AuditLog
from app.services.mailer import Mail

# An account this young with no devices yet is being used by whoever created it.
NEW_ACCOUNT_WINDOW = timedelta(hours=1)
# The least recently used devices beyond this are forgotten.
MAX_DEVICES_PER_USER = 20

# First match wins, so browsers that also claim to be Chrome or Safari come first.
_BROWSERS = (
    ("Edg", "Edge"),
    ("OPR/", "Opera"),
    ("SamsungBrowser/", "Samsung Internet"),
    ("Firefox/", "Firefox"),
    ("FxiOS/", "Firefox"),
    ("Chrome/", "Chrome"),
    ("CriOS/", "Chrome"),
    ("Safari/", "Safari"),
)
_SYSTEMS = (
    ("iPhone", "iPhone"),
    ("iPad", "iPad"),
    ("Android", "Android"),
    ("Windows", "Windows"),
    ("Macintosh", "macOS"),
    ("CrOS", "ChromeOS"),
    ("Linux", "Linux"),
)


@dataclass(frozen=True, slots=True)
class DeviceCheck:
    # Give this to the client to keep; None when the device isn't being remembered.
    token: str | None = None
    # Send this once the sign-in has been committed.
    notice: Mail | None = None


def describe_user_agent(user_agent: str | None) -> str:
    """Browser and system in words, from fixed lists only.

    The header is chosen by whoever signed in, and this text goes into an email to the
    account owner. Quoting it would let an attacker write part of that email.
    """
    agent = user_agent or ""
    browser = next((name for mark, name in _BROWSERS if mark in agent), None)
    system = next((name for mark, name in _SYSTEMS if mark in agent), None)
    if browser and system:
        return f"{browser} on {system}"
    return browser or system or "an unknown app"


def describe_ip(ip_address: str | None) -> str:
    # Behind a proxy this comes from a header, so it is only quoted if it is an address.
    try:
        return str(ipaddress.ip_address((ip_address or "").partition("%")[0]))
    except ValueError:
        return "unknown"


def _notice(user: User, *, user_agent: str | None, ip_address: str | None, at: datetime) -> Mail:
    body = (
        "Your account was just signed in to from a browser or device we don't "
        "recognise.\n\n"
        f"Device: {describe_user_agent(user_agent)}\n"
        f"IP address: {describe_ip(ip_address)}\n"
        f"Time: {at:%Y-%m-%d %H:%M} UTC\n\n"
        "If this was you, there is nothing to do. You may see this again after "
        "clearing your cookies or signing out everywhere.\n\n"
        "If it wasn't you, open the app the way you normally do and reset your "
        "password. That signs out every device, including this one."
    )
    return Mail(to=user.email, subject="New sign-in to your account", body=body)


class DeviceService:
    """Works in the caller's transaction; never commits."""

    def __init__(self, session: AsyncSession, settings: Settings, audit: AuditLog) -> None:
        self.session = session
        self.settings = settings
        self.audit = audit

    async def check_in(
        self,
        user: User,
        token: str | None,
        *,
        session_id: uuid.UUID,
        user_agent: str | None,
        ip_address: str | None,
    ) -> DeviceCheck:
        """Recognise the device behind a completed sign-in, or remember it as new."""
        if not user.email_verified:
            return DeviceCheck()
        now = utcnow()
        if token is not None:
            # One statement, so a device being forgotten right now can't be revived.
            known = await self.session.scalar(
                update(KnownDevice)
                .where(
                    KnownDevice.user_id == user.id,
                    KnownDevice.token_hash == hash_opaque_token(token),
                    KnownDevice.last_seen_at >= now - self._ttl,
                )
                .values(last_seen_at=now, session_id=session_id)
                .returning(KnownDevice.id)
            )
            if known is not None:
                return DeviceCheck(token=token)

        total, recent = (
            await self.session.execute(
                select(
                    func.count(),
                    func.count().filter(KnownDevice.created_at > now - timedelta(hours=1)),
                ).where(KnownDevice.user_id == user.id)
            )
        ).one()
        first_of_new_account = (
            total == 0
            and now - user.created_at < NEW_ACCOUNT_WINDOW
            and not await self._ended_a_session(user.id)
        )
        notify = (
            self.settings.new_device_emails
            and not first_of_new_account
            and recent < self.settings.new_device_email_limit
        )
        # Always a fresh token: adopting the one presented would let somebody plant a
        # token they know in a victim's browser and be "known" after the next sign-in.
        token = new_opaque_token()
        self.session.add(
            KnownDevice(
                user_id=user.id,
                token_hash=hash_opaque_token(token),
                session_id=session_id,
                last_seen_at=now,
            )
        )
        await self.session.flush()
        if total >= MAX_DEVICES_PER_USER:
            keep = (
                select(KnownDevice.id)
                .where(KnownDevice.user_id == user.id)
                .order_by(KnownDevice.last_seen_at.desc())
                .limit(MAX_DEVICES_PER_USER)
            )
            await self.forget(user.id, KnownDevice.id.not_in(keep))
        if not first_of_new_account:
            self.audit.record(
                AuditAction.NEW_DEVICE,
                actor_id=user.id,
                target_type="token_family",
                target_id=session_id,
                notified=notify,
            )
        notice = (
            _notice(user, user_agent=user_agent, ip_address=ip_address, at=now) if notify else None
        )
        return DeviceCheck(token=token, notice=notice)

    async def _ended_a_session(self, user_id: uuid.UUID) -> bool:
        # No devices because they were just forgotten is not the same as never having any.
        return bool(
            await self.session.scalar(
                select(
                    exists().where(
                        RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_not(None)
                    )
                )
            )
        )

    async def forget(self, user_id: uuid.UUID, *only: ColumnElement[bool]) -> None:
        """Forget the user's devices (those matching ``only``): next time, they're new."""
        await self.session.execute(
            delete(KnownDevice)
            .where(KnownDevice.user_id == user_id, *only)
            .execution_options(synchronize_session=False)
        )

    @property
    def _ttl(self) -> timedelta:
        return timedelta(seconds=self.settings.known_device_ttl_seconds)
