"""Application settings, loaded from environment variables (and an optional .env file)."""

from __future__ import annotations

import base64
import binascii
from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_JWT_SECRET = "dev-only-insecure-secret-change-me-0123456789"  # noqa: S105


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "secure-auth-file-share"
    environment: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"
    cors_origins: list[str] = Field(default_factory=list)
    # Only honour X-Forwarded-For when the app sits behind a proxy you control.
    trust_proxy_headers: bool = False

    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/fileshare"
    db_pool_size: int = 10
    redis_url: str = "redis://localhost:6379/0"

    # --- tokens -------------------------------------------------------------------------
    jwt_secret: SecretStr = SecretStr(_DEV_JWT_SECRET)
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    jwt_issuer: str = "secure-auth-file-share"
    jwt_audience: str = "secure-auth-file-share-api"
    access_token_ttl_seconds: int = Field(default=900, ge=30)
    refresh_token_ttl_seconds: int = Field(default=14 * 24 * 3600, ge=300)

    # --- login throttling ---------------------------------------------------------------
    login_max_attempts_per_email: int = Field(default=5, ge=1)
    login_max_attempts_per_ip: int = Field(default=20, ge=1)
    login_window_seconds: int = Field(default=300, ge=1)
    share_link_max_hits_per_ip: int = Field(default=60, ge=1)
    share_link_window_seconds: int = Field(default=60, ge=1)
    # When Redis is unreachable: fail closed (reject logins) unless explicitly opted out.
    rate_limit_fail_open: bool = False

    # --- browser sessions (refresh token in an HttpOnly cookie) --------------------------
    # Clients opt in per request with "X-Token-Delivery: cookie" on /auth/login. The
    # refresh token then never reaches JavaScript; /auth/refresh and /auth/logout read it
    # from the cookie and require a matching X-CSRF-Token header.
    refresh_cookie_name: str = "safs_refresh"
    csrf_cookie_name: str = "safs_csrf"
    # Keep True outside local plain-HTTP development.
    cookie_secure: bool = True
    cookie_domain: str | None = None

    password_min_length: int = Field(default=12, ge=8)

    # --- two-factor authentication (TOTP) ------------------------------------------------
    # Shown as the account name's prefix in authenticator apps.
    mfa_issuer: str = "Secure File Share"
    # Lifetime of the token that links a password (or OAuth) step to the TOTP step.
    mfa_challenge_ttl_seconds: int = Field(default=300, ge=30, le=1800)
    # Second-factor guesses per account, across login, enable, disable and regenerate.
    mfa_max_attempts: int = Field(default=5, ge=1)
    mfa_window_seconds: int = Field(default=300, ge=1)
    mfa_recovery_code_count: int = Field(default=10, ge=4, le=20)
    # 32 random bytes, base64url-encoded (see .env.example for a one-liner).
    # Encrypts TOTP seeds at rest. If unset, a key is derived from JWT_SECRET, which then
    # can't be rotated without re-enrolling everyone; set it in production.
    mfa_encryption_key: SecretStr | None = None

    # --- passkeys (WebAuthn) -------------------------------------------------------------
    # The relying party id is the domain passkeys are bound to (no scheme or port). Every
    # origin must be that domain or a subdomain of it; the browser enforces the same.
    webauthn_rp_id: str = "localhost"
    webauthn_rp_name: str = "Secure File Share"
    # Origins allowed to run the ceremonies (your frontend), e.g. https://app.example.com.
    webauthn_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])
    # How long a registration or sign-in ceremony (its challenge) stays valid.
    webauthn_challenge_ttl_seconds: int = Field(default=300, ge=30, le=900)
    webauthn_max_credentials: int = Field(default=10, ge=1, le=50)

    # --- email verification -------------------------------------------------------------
    # Unverified accounts can sign in and read what is shared with them, but cannot
    # upload or share until they prove they own the address.
    require_verified_email: bool = True
    email_verification_ttl_seconds: int = Field(default=24 * 3600, ge=300)
    # Where the link in the email points (your frontend, which POSTs the token to
    # /auth/verify-email). Must contain "{token}".
    email_verification_url: str = "http://localhost:3000/verify-email?token={token}"
    email_verification_resend_limit: int = Field(default=3, ge=1)
    email_verification_resend_window_seconds: int = Field(default=3600, ge=1)
    # --- password reset -----------------------------------------------------------------
    password_reset_ttl_seconds: int = Field(default=1800, ge=60, le=24 * 3600)
    # Your frontend page, which POSTs the token and a new password to
    # /auth/password-reset/confirm. Must contain "{token}".
    password_reset_url: str = "http://localhost:3000/reset-password?token={token}"  # noqa: S105
    password_reset_max_per_email: int = Field(default=3, ge=1)
    password_reset_max_per_ip: int = Field(default=10, ge=1)
    password_reset_window_seconds: int = Field(default=3600, ge=1)

    # --- new sign-in emails --------------------------------------------------------------
    # Email the owner when a browser that hasn't signed in before signs in.
    new_device_emails: bool = True
    # Per account and hour; further new devices are still audited.
    new_device_email_limit: int = Field(default=5, ge=1)
    # A device not seen for this long counts as new again. Browsers cap cookies at 400 days.
    known_device_ttl_seconds: int = Field(default=180 * 24 * 3600, ge=3600, le=400 * 24 * 3600)

    # Without SMTP_HOST the email is only logged (development).
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_starttls: bool = True
    smtp_timeout_seconds: float = 10.0
    mail_from: str = "Secure File Share <no-reply@localhost>"

    # --- object storage (S3 / MinIO) ----------------------------------------------------
    s3_endpoint_url: str | None = None
    # Endpoint used when signing URLs handed to browsers (e.g. http://localhost:9000 when
    # the API talks to MinIO over the docker network as http://minio:9000).
    s3_public_endpoint_url: str | None = None
    s3_region: str = "us-east-1"
    s3_bucket: str = "fileshare"
    s3_access_key_id: str | None = None
    s3_secret_access_key: SecretStr | None = None
    s3_create_bucket: bool = False
    max_upload_bytes: int = Field(default=50 * 1024 * 1024, ge=1)
    # Direct-to-S3 uploads bypass the API, so they can be much larger.
    direct_upload_max_bytes: int = Field(default=5 * 1024 * 1024 * 1024, ge=1)
    upload_intent_ttl_seconds: int = Field(default=900, ge=60)
    download_url_default_ttl_seconds: int = Field(default=300, ge=10)
    download_url_max_ttl_seconds: int = Field(default=3600, ge=10)
    share_link_redirect_ttl_seconds: int = Field(default=60, ge=10)
    share_link_max_ttl_seconds: int = Field(default=7 * 24 * 3600, ge=60)

    # --- background cleanup (python -m app.cleanup) -----------------------------------
    cleanup_interval_seconds: int = Field(default=3600, ge=10)
    cleanup_batch_size: int = Field(default=500, ge=1, le=10_000)
    # Expired upload intents are discarded this long after expiry. Must exceed the
    # window in which an expired intent can still be completed (5 minutes).
    cleanup_upload_grace_seconds: int = Field(default=3600, ge=600)
    # Expired refresh tokens and dead share links are kept this long (reuse detection,
    # forensics, owners' link listings) before they are deleted.
    cleanup_retention_seconds: int = Field(default=7 * 24 * 3600, ge=0)

    # --- OAuth --------------------------------------------------------------------------
    oauth_redirect_base_url: str = "http://localhost:8000"
    oauth_state_ttl_seconds: int = Field(default=600, ge=60, le=3600)
    # Frontend pages the callback may send a browser back to with a one-time code, matched
    # exactly. Empty: the callback only ever answers with JSON.
    oauth_frontend_redirect_uris: list[str] = Field(default_factory=list)
    # How long the frontend has to exchange that code at POST /auth/oauth/token.
    oauth_handoff_ttl_seconds: int = Field(default=60, ge=10, le=600)
    github_client_id: str | None = None
    github_client_secret: SecretStr | None = None
    google_client_id: str | None = None
    google_client_secret: SecretStr | None = None

    @field_validator("mfa_encryption_key", mode="before")
    @classmethod
    def _empty_key_is_unset(cls, value: object) -> object:
        # "MFA_ENCRYPTION_KEY=" (as in .env.example) means "not set".
        return None if value == "" else value

    @model_validator(mode="after")
    def _check_production_safety(self) -> Settings:
        secret = self.jwt_secret.get_secret_value()
        if self.environment == "production":
            if secret == _DEV_JWT_SECRET:
                raise ValueError("JWT_SECRET must be set in production")
            if len(secret) < 32:
                raise ValueError("JWT_SECRET must be at least 32 characters")
        if "{token}" not in self.email_verification_url:
            raise ValueError("EMAIL_VERIFICATION_URL must contain {token}")
        if "{token}" not in self.password_reset_url:
            raise ValueError("PASSWORD_RESET_URL must contain {token}")
        if "*" in self.cors_origins:
            # CORS with credentials (needed for the refresh cookie) forbids a wildcard.
            raise ValueError("CORS_ORIGINS must list explicit origins, not *")
        if self.environment == "production" and not self.cookie_secure:
            raise ValueError("COOKIE_SECURE must be true in production")
        if self.mfa_encryption_key is not None:
            try:
                raw = base64.urlsafe_b64decode(self.mfa_encryption_key.get_secret_value())
            except (ValueError, binascii.Error) as exc:
                raise ValueError("MFA_ENCRYPTION_KEY must be base64url") from exc
            if len(raw) != 32:
                raise ValueError("MFA_ENCRYPTION_KEY must decode to 32 bytes")
        self._check_webauthn()
        self._check_oauth_frontends()
        if self.download_url_default_ttl_seconds > self.download_url_max_ttl_seconds:
            raise ValueError("DOWNLOAD_URL_DEFAULT_TTL_SECONDS exceeds the max TTL")
        return self

    def _check_oauth_frontends(self) -> None:
        for uri in self.oauth_frontend_redirect_uris:
            parts = urlsplit(uri)
            if parts.scheme not in ("https", "http") or not parts.hostname or "@" in parts.netloc:
                raise ValueError(f"OAUTH_FRONTEND_REDIRECT_URIS entry {uri!r} is not a web URL")
            if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1"):
                raise ValueError(f"OAUTH_FRONTEND_REDIRECT_URIS entry {uri!r} must use https")
            if parts.query or "#" in uri:
                raise ValueError(
                    f"OAUTH_FRONTEND_REDIRECT_URIS entry {uri!r} must not have a query or fragment"
                )

    def _check_webauthn(self) -> None:
        rp_id = self.webauthn_rp_id
        if not rp_id or "/" in rp_id or ":" in rp_id or rp_id != rp_id.lower():
            raise ValueError("WEBAUTHN_RP_ID must be a bare lowercase domain, like example.com")
        if not self.webauthn_origins:
            raise ValueError("WEBAUTHN_ORIGINS must list at least one origin")
        for origin in self.webauthn_origins:
            parts = urlsplit(origin)
            host = parts.hostname or ""
            if parts.scheme not in ("https", "http") or parts.path not in ("", "/"):
                raise ValueError(f"WEBAUTHN_ORIGINS entry {origin!r} is not an origin")
            if host != rp_id and not host.endswith("." + rp_id):
                raise ValueError(f"WEBAUTHN_ORIGINS entry {origin!r} is outside {rp_id}")
            # Browsers only allow WebAuthn over plain http on localhost.
            if parts.scheme == "http" and host != "localhost":
                raise ValueError(f"WEBAUTHN_ORIGINS entry {origin!r} must use https")


@lru_cache
def get_settings() -> Settings:
    return Settings()
