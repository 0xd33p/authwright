"""Lets users who forgot their password set a new one."""

from datetime import UTC, datetime
from typing import Annotated

from pydantic import BaseModel, Field
from pydantic.alias_generators import to_camel

from authwright._ids import generate_id
from authwright.account_limits import may_email, remember_device
from authwright.adapter import Operations, Where
from authwright.credentials import find_credential_account
from authwright.email_change_links import revoke_email_change_links
from authwright.email_password import check_password_length
from authwright.emails import Email, encode_uri_component
from authwright.endpoints import Endpoint, Redirect, RequestContext
from authwright.http import APIError
from authwright.models import Account, User, Verification
from authwright.options import EmailPassword, PasswordResetEmail
from authwright.redirects import set_query_parameter

_REQUESTED: dict[str, object] = {
    "status": True,
    "message": "If this email exists in our system, check your email for the reset link",
}
_TOKEN_LENGTH = 24


def _identifier(token: str) -> str:
    return f"reset-password:{token}"


def _invalid_token() -> APIError:
    return APIError(400, "INVALID_TOKEN", "Invalid token")


class RequestPasswordResetBody(BaseModel):
    email: Email
    redirect_to: Annotated[str, Field(alias="redirectTo")] = ""


async def _request_password_reset(ctx: RequestContext) -> dict[str, object]:
    body = ctx.parse_body(RequestPasswordResetBody)
    options = ctx.auth.email_password
    if options is None or options.send_reset_password is None:
        raise APIError(400, "RESET_PASSWORD_DISABLED", "Reset password isn't enabled")
    record = await ctx.auth.adapter.find_one("user", [Where("email", body.email.lower())])
    if record is not None:
        user = User.model_validate(record)
        send = options.send_reset_password

        # Stored and sent after the response, so that both answers take as long.
        async def send_link() -> None:
            # Dropped without a word, as the answer must not depend on the account.
            if not await may_email(ctx, "reset-password", user.email):
                return
            token = await _create_token(ctx, options, user.id)
            url = (
                f"{ctx.auth.url}/reset-password/{token}"
                f"?callbackURL={encode_uri_component(body.redirect_to)}"
            )
            await send(PasswordResetEmail(user=user, url=url, token=token))

        ctx.after_response(send_link)
    return _REQUESTED


async def _create_token(ctx: RequestContext, options: EmailPassword, user_id: str) -> str:
    now = datetime.now(UTC)
    await ctx.auth.adapter.delete_many("verification", [Where("expires_at", now, "lt")])
    token = generate_id(_TOKEN_LENGTH)
    verification = Verification(
        identifier=_identifier(token),
        value=user_id,
        expires_at=now + options.reset_password_token_expires_in,
    )
    await ctx.auth.adapter.create("verification", verification.to_record())
    return token


def _unexpired(token: str) -> list[Where]:
    return [
        Where("identifier", _identifier(token)),
        Where("expires_at", datetime.now(UTC), "gt"),
    ]


async def _reset_password_callback(ctx: RequestContext) -> Redirect:
    """Check the link in the email, and hand the token to the application's page."""
    # `GET` requests pass the origin checks, so the redirect has to be checked here.
    ctx.auth.origins.check_redirects(ctx.request, None)
    callback_url = ctx.request.query.get("callbackURL", "")
    if not callback_url:
        raise APIError(400, "VALIDATION_ERROR", "[query.callbackURL] Field required")
    token = ctx.path_params["token"]
    if await ctx.auth.adapter.find_one("verification", _unexpired(token)) is None:
        return Redirect(set_query_parameter(callback_url, "error", "INVALID_TOKEN"))
    return Redirect(set_query_parameter(callback_url, "token", token))


class ResetPasswordBody(BaseModel):
    model_config = {"alias_generator": to_camel}

    new_password: Annotated[str, Field(repr=False)]
    token: Annotated[str, Field(repr=False)] = ""


async def _reset_password(ctx: RequestContext) -> dict[str, bool]:
    body = ctx.parse_body(ResetPasswordBody)
    options = ctx.auth.email_password
    if options is None:
        raise APIError(400, "EMAIL_PASSWORD_DISABLED", "Email and password is not enabled")
    token = body.token or ctx.request.query.get("token", "")
    if not token:
        raise _invalid_token()
    check_password_length(options, body.new_password)

    verification = await ctx.auth.adapter.find_one("verification", _unexpired(token))
    if verification is None:
        raise _invalid_token()
    user_id = str(verification["value"])
    record = await ctx.auth.adapter.find_one("user", [Where("id", user_id)])
    if record is None:
        raise APIError(400, "USER_NOT_FOUND", "User not found")
    # Hash before the transaction, so that it stays short.
    password_hash = await options.hasher.hash(body.new_password)

    async with ctx.auth.adapter.transaction() as transaction:
        # Of the requests that arrive together, only one gets the token.
        if await transaction.consume_one("verification", _unexpired(token)) is None:
            raise _invalid_token()
        await _set_password(transaction, user_id, password_hash)
        await revoke_email_change_links(transaction, user_id)
        if options.revoke_sessions_on_password_reset:
            await transaction.delete_many("session", [Where("user_id", user_id)])

    # The link came by email, so this browser is the owner's even while others are refused.
    remember_device(ctx, user_id, password_hash)
    if options.on_password_reset is not None:
        await options.on_password_reset(User.model_validate(record))
    return {"status": True}


async def _set_password(operations: Operations, user_id: str, password_hash: str) -> None:
    account = await find_credential_account(operations, user_id)
    if account is None:  # The user signed up another way.
        new = Account(
            user_id=user_id, provider_id="credential", account_id=user_id, password=password_hash
        )
        await operations.create("account", new.to_record())
        return
    await operations.update(
        "account",
        [Where("id", account.id)],
        {"password": password_hash, "updated_at": datetime.now(UTC)},
    )


PASSWORD_RESET_ENDPOINTS = (
    Endpoint("POST", "/request-password-reset", _request_password_reset, RequestPasswordResetBody),
    Endpoint("GET", "/reset-password/{token}", _reset_password_callback),
    Endpoint("POST", "/reset-password", _reset_password, ResetPasswordBody),
)
