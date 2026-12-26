"""Roles and bans, with the routes of the better-auth admin plugin that manage them."""

from datetime import UTC, datetime, timedelta
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

from authwright.adapter import Adapter, Where
from authwright.email_change_links import revoke_email_change_links
from authwright.endpoints import Endpoint, RequestContext
from authwright.http import APIError
from authwright.models import AuthSession, User
from authwright.options import Admin
from authwright.sessions import require_session

_NO_REASON = "No reason"
_MAX_REASON_LENGTH = 1000
_MAX_BAN_SECONDS = 100 * 365 * 86400


async def ban(
    adapter: Adapter, user_id: str, reason: str | None, expires_in: timedelta | None
) -> User | None:
    """Ban a user and end every session. Return `None` if there is no such user."""
    if expires_in is not None and expires_in <= timedelta(0):
        raise ValueError("expires_in must be positive")
    now = datetime.now(UTC)
    async with adapter.transaction() as transaction:
        record = await transaction.update(
            "user",
            [Where("id", user_id)],
            {
                "banned": True,
                "ban_reason": reason or _NO_REASON,
                "ban_expires": None if expires_in is None else now + expires_in,
                "updated_at": now,
            },
        )
        if record is None:
            return None
        await revoke_email_change_links(transaction, user_id)
        await transaction.delete_many("session", [Where("user_id", user_id)])
    return User.model_validate(record)


async def unban(adapter: Adapter, user_id: str) -> User | None:
    async with adapter.transaction() as transaction:
        record = await transaction.update(
            "user",
            [Where("id", user_id)],
            {
                "banned": False,
                "ban_reason": None,
                "ban_expires": None,
                "updated_at": datetime.now(UTC),
            },
        )
        # None should be left. One that slipped in during the ban must not come back to life.
        await transaction.delete_many("session", [Where("user_id", user_id)])
    return None if record is None else User.model_validate(record)


async def change_role(adapter: Adapter, user_id: str, role: str) -> User | None:
    record = await adapter.update(
        "user", [Where("id", user_id)], {"role": role, "updated_at": datetime.now(UTC)}
    )
    return None if record is None else User.model_validate(record)


def join_roles(options: Admin, role: str | list[str]) -> str:
    """Return the stored form. Raise `ValueError` for a role that is not listed."""
    roles = [role] if isinstance(role, str) else role
    if not roles or any(item not in options.roles for item in roles):
        raise ValueError("Unknown role")
    return ",".join(dict.fromkeys(roles))


def _options(ctx: RequestContext) -> Admin:
    options = ctx.auth.admin
    if options is None:  # The routes exist only when it is set.
        raise APIError(404, "NOT_FOUND", "Not found")
    return options


async def _require_admin(ctx: RequestContext, code: str, action: str) -> AuthSession:
    current = await require_session(ctx)
    if not current.user.has_role(*_options(ctx).admin_roles):
        raise APIError(403, code, f"You are not allowed to {action}")
    return current


def _require_fresh(ctx: RequestContext, current: AuthSession) -> None:
    """For changes that give access."""
    fresh_age = ctx.auth.session.fresh_age
    if fresh_age and datetime.now(UTC) - current.session.created_at >= fresh_age:
        raise APIError(403, "SESSION_NOT_FRESH", "Session is not fresh")


def _found(user: User | None) -> dict[str, object]:
    if user is None:
        raise APIError(404, "USER_NOT_FOUND", "User not found")
    return {"user": user}


class BanUserBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    user_id: str
    ban_reason: Annotated[str | None, Field(max_length=_MAX_REASON_LENGTH)] = None
    ban_expires_in: Annotated[int | float | None, Field(ge=1, le=_MAX_BAN_SECONDS)] = None
    """In seconds. Without it, the ban has no end."""


async def _ban_user(ctx: RequestContext) -> dict[str, object]:
    body = ctx.parse_body(BanUserBody)
    current = await _require_admin(ctx, "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS", "ban users")
    if body.user_id == current.user.id:
        raise APIError(400, "YOU_CANNOT_BAN_YOURSELF", "You cannot ban yourself")
    seconds = body.ban_expires_in
    expires_in = None if seconds is None else timedelta(seconds=seconds)
    return _found(await ban(ctx.auth.adapter, body.user_id, body.ban_reason, expires_in))


class UnbanUserBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    user_id: str


async def _unban_user(ctx: RequestContext) -> dict[str, object]:
    body = ctx.parse_body(UnbanUserBody)
    current = await _require_admin(ctx, "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS", "ban users")
    _require_fresh(ctx, current)
    return _found(await unban(ctx.auth.adapter, body.user_id))


class SetRoleBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    user_id: str
    role: str | list[str]


async def _set_role(ctx: RequestContext) -> dict[str, object]:
    body = ctx.parse_body(SetRoleBody)
    current = await _require_admin(
        ctx, "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE", "change users role"
    )
    _require_fresh(ctx, current)
    options = _options(ctx)
    try:
        role = join_roles(options, body.role)
    except ValueError:
        raise APIError(
            400,
            "YOU_ARE_NOT_ALLOWED_TO_SET_NON_EXISTENT_VALUE",
            "You are not allowed to set a non-existent role value",
        ) from None
    return _found(await change_role(ctx.auth.adapter, body.user_id, role))


ADMIN_ENDPOINTS = (
    Endpoint("POST", "/admin/ban-user", _ban_user, BanUserBody),
    Endpoint("POST", "/admin/unban-user", _unban_user, UnbanUserBody),
    Endpoint("POST", "/admin/set-role", _set_role, SetRoleBody),
)
