"""The ways a user can sign in: list them and remove one. Linking is in `social`."""

from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

from authwright.adapter import Operations, Where
from authwright.endpoints import AuthContext, Endpoint, RequestContext
from authwright.http import APIError
from authwright.models import Account
from authwright.sessions import require_fresh_session, require_session


async def lock_user(transaction: Operations, user_id: str) -> None:
    """Make other transactions that change this user's accounts wait for this one.

    Call it first in the transaction. Writing the row locks it, so what is read afterwards
    includes what the others have done.
    """
    await transaction.update("user", [Where("id", user_id)], {"updated_at": datetime.now(UTC)})


async def _accounts(operations: Operations, user_id: str) -> list[Account]:
    rows = await operations.find_many("account", [Where("user_id", user_id)])
    return [Account.model_validate(row) for row in rows]


def _can_sign_in(auth: AuthContext, account: Account) -> bool:
    if account.provider_id == "credential":
        return auth.email_password is not None and account.password is not None
    return account.provider_id in auth.social_providers


async def _list_accounts(ctx: RequestContext) -> list[dict[str, object]]:
    current = await require_session(ctx)
    accounts = await _accounts(ctx.auth.adapter, current.user.id)
    # Named one by one, so that a password hash or a token can never come along.
    return [
        {
            "id": account.id,
            "providerId": account.provider_id,
            "accountId": account.account_id,
            "userId": account.user_id,
            "createdAt": account.created_at,
            "updatedAt": account.updated_at,
            "scopes": [scope for scope in (account.scope or "").split(",") if scope],
        }
        for account in sorted(accounts, key=lambda item: item.created_at)
    ]


class UnlinkAccountBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    account_id: str
    """The `id` from `/list-accounts`, not the ID at the provider."""


async def _unlink_account(ctx: RequestContext) -> dict[str, bool]:
    body = ctx.parse_body(UnlinkAccountBody)
    current = await require_session(ctx)
    require_fresh_session(ctx, current)
    async with ctx.auth.adapter.transaction() as transaction:
        # Two requests together must not each leave the account that the other removes.
        await lock_user(transaction, current.user.id)
        accounts = await _accounts(transaction, current.user.id)
        if not any(account.id == body.account_id for account in accounts):
            raise APIError(400, "ACCOUNT_NOT_FOUND", "Account not found")
        if not any(
            _can_sign_in(ctx.auth, account) for account in accounts if account.id != body.account_id
        ):
            raise APIError(
                400, "FAILED_TO_UNLINK_LAST_ACCOUNT", "You can't unlink your last account"
            )
        await transaction.delete_many(
            "account", [Where("id", body.account_id), Where("user_id", current.user.id)]
        )
    return {"status": True}


ACCOUNT_ENDPOINTS = (
    Endpoint("GET", "/list-accounts", _list_accounts),
    Endpoint("POST", "/unlink-account", _unlink_account, UnlinkAccountBody),
)
