"""The server's record of each link that changes an address.

The link holds a signed token, which cannot be taken back by itself. It works only
while its record exists, so deleting the record ends the link.
"""

from datetime import UTC, datetime, timedelta

from authwright._ids import generate_id
from authwright.adapter import Operations, Where
from authwright.models import Verification

_ID_LENGTH = 24


def _identifier(user_id: str) -> str:
    # By user, so that all links of one user can be ended together.
    return f"change-email:{user_id}"


async def create_email_change_link(
    operations: Operations, user_id: str, expires_in: timedelta
) -> str:
    """Record a new link and return the ID to put in its token."""
    now = datetime.now(UTC)
    await operations.delete_many("verification", [Where("expires_at", now, "lt")])
    link_id = generate_id(_ID_LENGTH)
    record = Verification(
        identifier=_identifier(user_id), value=link_id, expires_at=now + expires_in
    )
    await operations.create("verification", record.to_record())
    return link_id


async def consume_email_change_link(operations: Operations, user_id: str, link_id: str) -> bool:
    """Use up a link. Of the requests that arrive together, only one gets it."""
    record = await operations.consume_one(
        "verification",
        [
            Where("identifier", _identifier(user_id)),
            Where("value", link_id),
            Where("expires_at", datetime.now(UTC), "gt"),
        ],
    )
    return record is not None


async def revoke_email_change_links(operations: Operations, user_id: str) -> None:
    """End every pending link of a user."""
    await operations.delete_many("verification", [Where("identifier", _identifier(user_id))])
