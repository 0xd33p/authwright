"""Core models shared by every adapter and integration."""

from datetime import UTC, datetime
from typing import Annotated

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    SerializerFunctionWrapHandler,
    model_serializer,
)
from pydantic.alias_generators import to_camel

from authwright._ids import generate_id

# Limits on what a request may store. Without them, one request could fill the database.
MAX_NAME_LENGTH = 256
MAX_IMAGE_LENGTH = 2048
MAX_USER_AGENT_LENGTH = 512


def _now() -> datetime:
    return datetime.now(UTC)


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


def _serialize_datetime(value: datetime) -> str:
    # The better-auth JavaScript client reads the fraction as a whole number of
    # milliseconds, so microseconds would shift the date by up to 17 minutes.
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


UTCDatetime = Annotated[
    AwareDatetime,
    AfterValidator(_to_utc),
    PlainSerializer(_serialize_datetime, return_type=str, when_used="json"),
]
"""A timezone-aware datetime, converted to UTC. Naive datetimes are rejected."""

# Kept out of both API output and `repr`, so that it does not reach logs either.
_Secret = Annotated[str | None, Field(exclude=True, repr=False)]


class _CoreModel(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        extra="ignore",
        frozen=True,
        hide_input_in_errors=True,
        serialize_by_alias=True,
        validate_by_alias=True,
        validate_by_name=True,
    )

    id: str = Field(default_factory=generate_id)
    created_at: UTCDatetime = Field(default_factory=_now)
    updated_at: UTCDatetime = Field(default_factory=_now)

    def to_record(self) -> dict[str, object]:
        """Return every field for storage, including the ones hidden from API output."""
        return dict(self)


ADMIN_USER_FIELDS = ("role", "banned", "ban_reason", "ban_expires")


class User(_CoreModel):
    name: str
    email: Annotated[str, AfterValidator(str.lower)]
    email_verified: bool = False
    image: str | None = None
    # Present only for an application that has the columns of `AdminUserMixin`.
    role: str | None = None
    """One role, or several separated by commas."""
    banned: bool | None = None
    ban_reason: str | None = None
    ban_expires: UTCDatetime | None = None

    @model_serializer(mode="wrap")
    def _leave_out_admin_fields(self, handler: SerializerFunctionWrapHandler):
        # Without an annotation, so that the schema stays that of the model.
        data = handler(self)
        if not self._has_admin_fields():
            for name in (*ADMIN_USER_FIELDS, "banReason", "banExpires"):
                data.pop(name, None)
        return data

    def _has_admin_fields(self) -> bool:
        return self.role is not None or self.banned is not None

    def to_record(self) -> dict[str, object]:
        record = super().to_record()
        if not self._has_admin_fields():  # The table has no columns for them.
            for name in ADMIN_USER_FIELDS:
                del record[name]
        return record

    @property
    def is_banned(self) -> bool:
        """Whether a ban is in force now."""
        return bool(self.banned) and (self.ban_expires is None or self.ban_expires > _now())

    def has_role(self, *roles: str) -> bool:
        """Whether the user has any of these roles."""
        return bool(self.role) and not set(roles).isdisjoint((self.role or "").split(","))


class Session(_CoreModel):
    user_id: str
    token: str = Field(repr=False)
    expires_at: UTCDatetime
    ip_address: str | None = None
    user_agent: str | None = None


class AuthSession(BaseModel):
    """A valid session and the user it belongs to."""

    model_config = ConfigDict(frozen=True)

    session: Session
    user: User


class Account(_CoreModel):
    """A way for a user to sign in: a password or an external provider."""

    user_id: str
    provider_id: str
    account_id: str
    access_token: _Secret = None
    refresh_token: _Secret = None
    id_token: _Secret = None
    access_token_expires_at: UTCDatetime | None = None
    refresh_token_expires_at: UTCDatetime | None = None
    scope: str | None = None
    password: _Secret = None
    """The password hash, never the password itself."""


class Verification(_CoreModel):
    """A short-lived value, such as a password reset token."""

    identifier: str = Field(repr=False)
    value: str = Field(repr=False)
    expires_at: UTCDatetime


class ApiKey(_CoreModel):
    """A key that a script or another program uses instead of signing in."""

    config_id: str = "default"
    name: str | None = None
    start: str | None = None
    """The first characters of the key, to tell keys apart."""
    reference_id: str
    """The ID of the user who owns the key."""
    prefix: str | None = None
    key: str = Field(exclude=True, repr=False)
    """The hash of the key, never the key itself."""
    enabled: bool = True
    expires_at: UTCDatetime | None = None
    last_request: UTCDatetime | None = None
    request_count: int = 0
    rate_limit_enabled: bool = True
    rate_limit_time_window: int | None = None
    """In milliseconds."""
    rate_limit_max: int | None = None

    def to_response(self) -> dict[str, object]:
        """Return the fields that better-auth sends. Those not supported are `null`."""
        unsupported = ("remaining", "refillInterval", "refillAmount", "lastRefillAt")
        data: dict[str, object] = self.model_dump(mode="json", by_alias=True)
        return data | dict.fromkeys((*unsupported, "metadata", "permissions"))


class ApiKeyUser(BaseModel):
    """A valid API key and the user it belongs to."""

    model_config = ConfigDict(frozen=True)

    api_key: ApiKey
    user: User
