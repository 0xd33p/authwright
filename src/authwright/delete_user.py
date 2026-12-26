"""Lets users delete their account."""

import string
from datetime import UTC, datetime
from typing import Annotated

from pydantic import BaseModel, Field

from authwright._ids import generate_id
from authwright.account_limits import count_attempt, may_email
from authwright.adapter import Where
from authwright.credentials import find_credential_account
from authwright.email_change_links import revoke_email_change_links
from authwright.email_password import check_password_not_too_long
from authwright.emails import encode_uri_component
from authwright.endpoints import Endpoint, Redirect, RequestContext
from authwright.http import APIError
from authwright.models import User, Verification
from authwright.options import AccountDeletionEmail, DeleteUser
from authwright.sessions import clear_session_cookies, read_session, require_session

# The alphabet and length of tokens in better-auth.
_TOKEN_ALPHABET = string.digits + string.ascii_lowercase
_TOKEN_LENGTH = 32


def _identifier(token: str) -> str:
    return f"delete-account-{token}"


def _options(ctx: RequestContext) -> DeleteUser:
    if ctx.auth.delete_user is None:
        raise APIError(404, "NOT_FOUND", "Not found")
    return ctx.auth.delete_user


class DeleteUserBody(BaseModel):
    password: Annotated[str, Field(repr=False)] = ""
    token: Annotated[str, Field(repr=False)] = ""
    callback_url: Annotated[str, Field(alias="callbackURL")] = ""


async def _delete_user(ctx: RequestContext) -> dict[str, object]:
    body = ctx.parse_body(DeleteUserBody)
    current = await require_session(ctx)
    options = _options(ctx)
    user = current.user
    if body.password:
        await _check_password(ctx, user.id, body.password)

    if body.token:
        await _delete_with_token(ctx, options, user, body.token)
    elif options.send_verification is not None:
        send = options.send_verification
        token = await _create_token(ctx, options, user.id)
        url = (
            f"{ctx.auth.url}/delete-user/callback?token={token}"
            f"&callbackURL={encode_uri_component(body.callback_url or '/')}"
        )

        async def send_link() -> None:
            if await may_email(ctx, "delete-account", user.email):
                await send(AccountDeletionEmail(user=user, url=url, token=token))

        ctx.after_response(send_link)
        return {"success": True, "message": "Verification email sent"}
    else:
        fresh_age = ctx.auth.session.fresh_age
        age = datetime.now(UTC) - current.session.created_at
        if not body.password and fresh_age and age >= fresh_age:
            raise APIError(
                400, "SESSION_EXPIRED", "Session expired. Re-authenticate to perform this action."
            )
        await _delete(ctx, options, user)
    return {"success": True, "message": "User deleted"}


async def _check_password(ctx: RequestContext, user_id: str, password: str) -> None:
    if ctx.auth.email_password is None:
        raise APIError(400, "EMAIL_PASSWORD_DISABLED", "Email and password is not enabled")
    check_password_not_too_long(ctx.auth.email_password, password)
    account = await find_credential_account(ctx.auth.adapter, user_id)
    if account is None or not account.password:
        raise APIError(400, "CREDENTIAL_ACCOUNT_NOT_FOUND", "Credential account not found")
    attempt = await count_attempt(
        ctx, bucket=f"session:{user_id}", user_id=user_id, password_hash=account.password
    )
    if not await ctx.auth.email_password.hasher.verify(password, account.password):
        raise APIError(400, "INVALID_PASSWORD", "Invalid password")
    await attempt.succeeded()


async def _create_token(ctx: RequestContext, options: DeleteUser, user_id: str) -> str:
    token = generate_id(_TOKEN_LENGTH, _TOKEN_ALPHABET)
    verification = Verification(
        identifier=_identifier(token),
        value=user_id,
        expires_at=datetime.now(UTC) + options.token_expires_in,
    )
    await ctx.auth.adapter.create("verification", verification.to_record())
    return token


async def _delete_with_token(
    ctx: RequestContext, options: DeleteUser, user: User, token: str
) -> None:
    # Consumed first, so that requests which arrive together delete only once.
    consumed = await ctx.auth.adapter.consume_one(
        "verification",
        [
            Where("identifier", _identifier(token)),
            Where("value", user.id),
            Where("expires_at", datetime.now(UTC), "gt"),
        ],
    )
    if consumed is None:
        raise APIError(404, "INVALID_TOKEN", "Invalid token")
    await _delete(ctx, options, user)


async def _delete(ctx: RequestContext, options: DeleteUser, user: User) -> None:
    if options.before_delete is not None:
        await options.before_delete(user)
    async with ctx.auth.adapter.transaction() as transaction:
        await transaction.delete_many("session", [Where("user_id", user.id)])
        await transaction.delete_many("account", [Where("user_id", user.id)])
        await transaction.delete_many("verification", [Where("value", user.id)])
        await revoke_email_change_links(transaction, user.id)
        if ctx.auth.api_keys is not None:
            await transaction.delete_many("api_key", [Where("reference_id", user.id)])
        deleted = await transaction.delete_many("user", [Where("id", user.id)])
    clear_session_cookies(ctx)
    # Another request may have deleted the user first.
    if deleted and options.after_delete is not None:
        await options.after_delete(user)


async def _delete_user_callback(ctx: RequestContext) -> Redirect | dict[str, object]:
    """Complete the deletion from the link in the email."""
    # `GET` requests pass the origin checks, so the redirect has to be checked here.
    ctx.auth.origins.check_redirects(ctx.request, None)
    options = _options(ctx)
    token = ctx.request.query.get("token", "")
    if not token:
        raise APIError(400, "VALIDATION_ERROR", "[query.token] Field required")
    # The link alone is not enough: it has to be opened where the user is signed in.
    current = await read_session(ctx)
    if current is None:
        raise APIError(404, "FAILED_TO_GET_USER_INFO", "Failed to get user info")
    await _delete_with_token(ctx, options, current.user, token)
    if callback_url := ctx.request.query.get("callbackURL", ""):
        return Redirect(callback_url)
    return {"success": True, "message": "User deleted"}


DELETE_USER_ENDPOINTS = (
    Endpoint("POST", "/delete-user", _delete_user, DeleteUserBody),
    Endpoint("GET", "/delete-user/callback", _delete_user_callback),
)
