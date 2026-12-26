"""Options accepted by `Auth`."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Literal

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
class EmailPassword:
    """Turns on sign-up and sign-in with an email address and a password."""

    allow_sign_up: bool = True
    min_password_length: int = 8
    max_password_length: int = 128
    """Hashing very long passwords is slow, so keep a limit."""
    hasher: PasswordHasher = field(default_factory=ScryptHasher)

    def __post_init__(self) -> None:
        if not 1 <= self.min_password_length <= self.max_password_length:
            raise ValueError(
                "Password lengths must be at least 1, and the minimum must not be higher"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class RateLimitRule:
    """Allows `max` requests from one client. The count starts over after `window` without one."""

    window: timedelta
    max: int

    def __post_init__(self) -> None:
        if self.window < timedelta(milliseconds=1) or self.max < 1:
            raise ValueError("A rate limit needs a positive window and a max of at least 1")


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

    def __post_init__(self) -> None:
        RateLimitRule(window=self.window, max=self.max)
        if self.storage not in ("memory", "database"):
            raise ValueError("storage must be 'memory' or 'database'")
        if invalid := [path for path in self.rules if not path.startswith("/")]:
            raise ValueError(f"A rate limit path must start with a slash: {invalid[0]}")
