"""The account that holds a user's password."""

from authwright.adapter import Operations, Where
from authwright.models import Account


async def find_credential_account(operations: Operations, user_id: str) -> Account | None:
    record = await operations.find_one(
        "account",
        [
            Where("user_id", user_id),
            Where("provider_id", "credential"),
            Where("account_id", user_id),
        ],
    )
    return Account.model_validate(record) if record is not None else None
