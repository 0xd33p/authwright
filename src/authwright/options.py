"""Options accepted by `Auth`."""

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Literal

from authwright.models import User
from authwright.passwords import PasswordHasher, ScryptHasher

# Browsers cap cookies at this age, so a longer session would end early.
_MAX_COOKIE_AGE = timedelta(days=400)


@dataclass(frozen=True, slots=True, kw_only=True)
class SessionOptions:
    expires_in: timedelta = timedelta(days=7)
    """How long a session lasts without being extended."""
    update_age: timedelta = timedelta(days=1)
    """`GET /get-session` extends a session when this much time has passed since the last time."""
    fresh_age: timedelta = timedelta(days=1)
    """How long after sign-in sensitive endpoints accept a session. Zero means always."""

    def __post_init__(self) -> None:
        if not timedelta(seconds=1) <= self.expires_in <= _MAX_COOKIE_AGE:
            raise ValueError("expires_in must be between 1 second and 400 days")
        if self.update_age < timedelta(0) or self.fresh_age < timedelta(0):
            raise ValueError("update_age and fresh_age must not be negative")


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordResetEmail:
    """What to put in the email that lets a user set a new password."""

    user: User
    url: str = field(repr=False)
    """The link to send. It leads to the `redirectTo` page with the token."""
    token: str = field(repr=False)
    """The token in the link, to build a link of your own."""


@dataclass(frozen=True, slots=True, kw_only=True)
class EmailPassword:
    """Turns on sign-up and sign-in with an email address and a password."""

    allow_sign_up: bool = True
    min_password_length: int = 8
    max_password_length: int = 128
    """Hashing very long passwords is slow, so keep a limit."""
    hasher: PasswordHasher = field(default_factory=ScryptHasher)
    require_email_verification: bool = False
    """Refuse sign-in until the address is verified. Sign-up then signs nobody in, and answers
    the same way when the address is taken."""
    on_existing_user_sign_up: Callable[[User], Awaitable[None]] | None = None
    """With required verification, called when someone signs up with a taken address."""
    send_reset_password: Callable[[PasswordResetEmail], Awaitable[None]] | None = None
    """Sends the email with the link to set a new password. Password reset is off without it."""
    reset_password_token_expires_in: timedelta = timedelta(hours=1)
    revoke_sessions_on_password_reset: bool = False
    """Sign the user out everywhere after a reset."""
    on_password_reset: Callable[[User], Awaitable[None]] | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.min_password_length <= self.max_password_length:
            raise ValueError(
                "Password lengths must be at least 1, and the minimum must not be higher"
            )
        if self.reset_password_token_expires_in < timedelta(seconds=1):
            raise ValueError("reset_password_token_expires_in must be at least 1 second")


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationEmail:
    """What to put in the email that asks a user to verify their address."""

    user: User
    url: str = field(repr=False)
    """The link to send. Following it verifies the address."""
    token: str = field(repr=False)
    """The token in the link, to build a link of your own."""


@dataclass(frozen=True, slots=True, kw_only=True)
class EmailVerification:
    """Turns on email verification. authwright does not send email itself."""

    send_verification_email: Callable[[VerificationEmail], Awaitable[None]]
    send_on_sign_up: bool | None = None
    """`None` sends only if verification is required to sign in."""
    send_on_sign_in: bool = False
    """Send again when an unverified user tries to sign in and verification is required."""
    auto_sign_in_after_verification: bool = False
    after_email_verification: Callable[[User], Awaitable[None]] | None = None
    expires_in: timedelta = timedelta(hours=1)

    def __post_init__(self) -> None:
        if self.expires_in < timedelta(seconds=1):
            raise ValueError("expires_in must be at least 1 second")


@dataclass(frozen=True, slots=True, kw_only=True)
class ChangeEmailConfirmation:
    """What to put in the email that asks the current address to allow a change."""

    user: User
    new_email: str
    url: str = field(repr=False)
    """The link to send. Following it sends a verification email to `new_email`."""
    token: str = field(repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class ChangeEmail:
    """Lets users move to a new email address. It needs `EmailVerification`."""

    send_confirmation: Callable[[ChangeEmailConfirmation], Awaitable[None]] | None = None
    """Asks a verified current address to agree first. Recommended."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AccountDeletionEmail:
    """What to put in the email that confirms the deletion of an account."""

    user: User
    url: str = field(repr=False)
    """The link to send. It deletes the account when opened where the user is signed in."""
    token: str = field(repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class DeleteUser:
    """Lets users delete their account."""

    send_verification: Callable[[AccountDeletionEmail], Awaitable[None]] | None = None
    """Delete only after the user follows an emailed link. Recommended."""
    token_expires_in: timedelta = timedelta(days=1)
    """How long that link works."""
    before_delete: Callable[[User], Awaitable[None]] | None = None
    """Called before the user is deleted. Raise `APIError` to refuse."""
    after_delete: Callable[[User], Awaitable[None]] | None = None

    def __post_init__(self) -> None:
        if self.token_expires_in < timedelta(seconds=1):
            raise ValueError("token_expires_in must be at least 1 second")


@dataclass(frozen=True, slots=True, kw_only=True)
class RateLimitRule:
    """Allows `max` requests from one client. The count starts over after `window` without one."""

    window: timedelta
    max: int

    def __post_init__(self) -> None:
        if self.window < timedelta(milliseconds=1) or self.max < 1:
            raise ValueError("A rate limit needs a positive window and a max of at least 1")


@dataclass(frozen=True, slots=True, kw_only=True)
class ApiKeys:
    """Turns on API keys. The adapter needs an `api_key` model."""

    default_prefix: str = ""
    """Put in front of every key, such as `myapp_`, so that a leaked key can be recognized."""
    default_expires_in: timedelta | None = None
    """How long a key works when the client does not say. `None` means until deleted."""
    rate_limit: RateLimitRule | None = field(
        default_factory=lambda: RateLimitRule(window=timedelta(days=1), max=10)
    )
    """What a new key may do. The default, 10 requests a day, is that of better-auth.
    `None` means no limit."""
    require_name: bool = False

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-zA-Z0-9_-]{0,32}", self.default_prefix):
            raise ValueError("default_prefix may hold up to 32 letters, digits, _ and -")
        if self.default_expires_in is not None and self.default_expires_in <= timedelta(0):
            raise ValueError("default_expires_in must be positive")


@dataclass(frozen=True, slots=True, kw_only=True)
class Admin:
    """Turns on roles and bans. The user model needs `AdminUserMixin`."""

    roles: tuple[str, ...] = ("user", "admin")
    """Every role that a user can be given."""
    default_role: str = "user"
    admin_roles: tuple[str, ...] = ("admin",)
    """Roles that may use the `/admin` routes."""

    def __post_init__(self) -> None:
        if any(not role or "," in role for role in self.roles):
            raise ValueError("A role must not be empty or contain a comma")
        unknown = {self.default_role, *self.admin_roles} - set(self.roles)
        if unknown:
            raise ValueError(f"Not listed in roles: {', '.join(sorted(unknown))}")
        if self.default_role in self.admin_roles:
            raise ValueError("default_role must not be an admin role")


@dataclass(frozen=True, slots=True, kw_only=True)
class RateLimitOptions:
    """Limits how often one client can call each authentication route. On by default."""

    enabled: bool = True
    window: timedelta = timedelta(seconds=10)
    max: int = 100
    """The limit for routes without a stricter one. See `docs/rate-limiting.md`."""
    storage: Literal["memory", "database"] = "memory"
    """`memory` counts in each process. `database` needs a `rate_limit` model."""
    rules: Mapping[str, RateLimitRule | Literal[False]] = field(
        default_factory=dict[str, RateLimitRule | Literal[False]]
    )
    """Limits by path after the base path, such as `/sign-in/email`. `False` means no limit."""
    account: RateLimitRule | None = field(
        default_factory=lambda: RateLimitRule(window=timedelta(minutes=15), max=10)
    )
    """Wrong passwords for one account, from all addresses together. `None` means no limit."""
    recipient: RateLimitRule | None = field(
        default_factory=lambda: RateLimitRule(window=timedelta(hours=1), max=5)
    )
    """Emails of one kind to one address. `None` means no limit."""

    def __post_init__(self) -> None:
        RateLimitRule(window=self.window, max=self.max)
        if self.storage not in ("memory", "database"):
            raise ValueError("storage must be 'memory' or 'database'")
        if invalid := [path for path in self.rules if not path.startswith("/")]:
            raise ValueError(f"A rate limit path must start with a slash: {invalid[0]}")
