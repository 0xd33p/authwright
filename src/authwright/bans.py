"""Keeps banned users out. Used wherever someone gets in."""

from datetime import UTC, datetime

from authwright.adapter import Operations, Where
from authwright.http import APIError
from authwright.models import User


def banned_error() -> APIError:
    return APIError(403, "BANNED_USER", "You have been banned from this application")


async def refuse_banned_user(operations: Operations, user_id: str) -> None:
    """Raise if this user may not get a session. Clear a ban that has run out."""
    record = await operations.find_one("user", [Where("id", user_id)])
    if record is None or not record.get("banned"):
        return
    if User.model_validate(record).is_banned:
        raise banned_error()
    await operations.update(
        "user",
        # Unless a new ban arrived in the meantime.
        [Where("id", user_id), Where("ban_expires", datetime.now(UTC), "lte")],
        {"banned": False, "ban_reason": None, "ban_expires": None},
    )
