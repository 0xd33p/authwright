"""Lets signed-in users check and change their password."""

from datetime import UTC, datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

from authwright.account_limits import count_attempt, remember_device
from authwright.adapter import Where
from authwright.credentials import find_credential_account
from authwright.email_change_links import revoke_email_change_links
from authwright.email_password import check_password_length, check_password_not_too_long
from authwright.endpoints import Endpoint, RequestContext
from authwright.http import APIError
from authwright.options import EmailPassword
from authwright.sessions import create_session, require_session, set_session_cookies


def _options(ctx: RequestContext) -> EmailPassword:
    if ctx.auth.email_password is None:
        raise APIError(400, "EMAIL_PASSWORD_DISABLED", "Email and password is not enabled")
    return ctx.auth.email_password


def _invalid_password() -> APIError:
    return APIError(400, "INVALID_PASSWORD", "Invalid password")


class ChangePasswordBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    new_password: Annotated[str, Field(repr=False)]
    current_password: Annotated[str, Field(repr=False)]
    revoke_other_sessions: bool = False


async def _change_password(ctx: RequestContext) -> dict[str, object]:
    body = ctx.parse_body(ChangePasswordBody)
    options = _options(ctx)
    current = await require_session(ctx)
    check_password_length(options, body.new_password)
    check_password_not_too_long(options, body.current_password)

    user_id = current.user.id
    account = await find_credential_account(ctx.auth.adapter, user_id)
    if account is None or not account.password:
        raise APIError(400, "CREDENTIAL_ACCOUNT_NOT_FOUND", "Credential account not found")
    attempt = await count_attempt(
        ctx, bucket=f"session:{user_id}", user_id=user_id, password_hash=account.password
    )
    if not await options.hasher.verify(body.current_password, account.password):
        raise _invalid_password()
    await attempt.succeeded()
    # Hash before the transaction, so that it stays short.
    password_hash = await options.hasher.hash(body.new_password)

    remember = ctx.signed_cookie(ctx.auth.cookies.dont_remember) is None
    session = None
    async with ctx.auth.adapter.transaction() as transaction:
        updated = await transaction.update(
            "account",
            # The password may have been reset since it was checked.
            [Where("id", account.id), Where("password", account.password)],
            {"password": password_hash, "updated_at": datetime.now(UTC)},
        )
        if updated is None:
            raise _invalid_password()
        await revoke_email_change_links(transaction, user_id)
        if body.revoke_other_sessions:
            await transaction.delete_many("session", [Where("user_id", user_id)])
            session = await create_session(ctx, transaction, user_id, remember=remember)
    remember_device(ctx, user_id, password_hash)
    if session is None:
        return {"token": None, "user": current.user}
    set_session_cookies(ctx, session, remember=remember)
    return {"token": session.token, "user": current.user}


class VerifyPasswordBody(BaseModel):
    password: Annotated[str, Field(repr=False)]


async def _verify_password(ctx: RequestContext) -> dict[str, bool]:
    body = ctx.parse_body(VerifyPasswordBody)
    options = _options(ctx)
    current = await require_session(ctx)
    check_password_not_too_long(options, body.password)
    user_id = current.user.id
    account = await find_credential_account(ctx.auth.adapter, user_id)
    if account is None or not account.password:
        raise _invalid_password()
    attempt = await count_attempt(
        ctx, bucket=f"session:{user_id}", user_id=user_id, password_hash=account.password
    )
    if not await options.hasher.verify(body.password, account.password):
        raise _invalid_password()
    await attempt.succeeded()
    return {"status": True}


PASSWORD_CHANGE_ENDPOINTS = (
    Endpoint("POST", "/change-password", _change_password, ChangePasswordBody),
    Endpoint("POST", "/verify-password", _verify_password, VerifyPasswordBody),
)
