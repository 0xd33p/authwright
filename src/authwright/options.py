"""Options accepted by `Auth`."""

from dataclasses import dataclass
from datetime import timedelta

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
