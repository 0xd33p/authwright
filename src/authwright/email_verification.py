"""Lets users prove that they own their email address."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated

import jwt
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from authwright.account_limits import may_email
from authwright.adapter import UniqueViolationError, Where
from authwright.email_change_links import (
    consume_email_change_link,
    create_email_change_link,
    revoke_email_change_links,
)
from authwright.emails import Email, encode_uri_component
from authwright.endpoints import Endpoint, Redirect, RequestContext
from authwright.http import APIError
from authwright.models import User
from authwright.options import EmailVerification, VerificationEmail
from authwright.redirects import add_query_parameter
from authwright.sessions import read_session, start_session

_ALGORITHM = "HS256"

# The values of `requestType` in tokens that change an address.
CONFIRM_OLD_ADDRESS = "change-email-confirmation"
_VERIFY_NEW_ADDRESS = "change-email-verification"


def create_verification_token(
    secret: str,
    user: User,
    options: EmailVerification,
    *,
    update_to: str | None = None,
    request_type: str | None = None,
    link_id: str | None = None,
) -> str:
    """Return a token in the format of better-auth.

    With `update_to`, the token is for moving `user` to that address. It needs the
    `link_id` of its record.
    """
    now = int(datetime.now(UTC).timestamp())
    expires_at = now + int(options.expires_in.total_seconds())
    claims: dict[str, object] = {"email": user.email, "userId": user.id}
    if update_to is not None:
        claims |= {"updateTo": update_to, "requestType": request_type, "jti": link_id}
    claims |= {"iat": now, "exp": expires_at}
    # Untyped only for keys of algorithms that are not used here.
    return jwt.encode(claims, secret, algorithm=_ALGORITHM)  # pyright: ignore[reportUnknownMemberType]


class _Claims(BaseModel):
    model_config = ConfigDict(strict=True)

    email: str
    user_id: Annotated[str | None, Field(alias="userId")] = None
    update_to: Annotated[Email | None, Field(alias="updateTo")] = None
    request_type: Annotated[str | None, Field(alias="requestType")] = None
    link_id: Annotated[str | None, Field(alias="jti")] = None


def send_after_response(
    ctx: RequestContext, options: EmailVerification, user: User, callback_url: str
) -> None:
    """Send the email once the response is out, so that the time taken reveals nothing."""

    async def send() -> None:
        if await may_email(ctx, "verification", user.email):
            await _send(ctx, options, user, callback_url)

    ctx.after_response(send)


def send_new_address_after_response(
    ctx: RequestContext,
    options: EmailVerification,
    user: User,
    new_email: str,
    callback_url: str,
    *,
    link_id: str,
) -> None:
    """Ask `new_email` to confirm that `user` may move to it."""

    async def send() -> None:
        # Counted apart, so that other accounts cannot use up the owner's own emails.
        if not await may_email(ctx, "new-address", new_email):
            return
        token = create_verification_token(
            ctx.auth.secret,
            user,
            options,
            update_to=new_email,
            request_type=_VERIFY_NEW_ADDRESS,
            link_id=link_id,
        )
        recipient = user.model_copy(update={"email": new_email})
        url = verification_link(ctx, token, callback_url)
        await options.send_verification_email(
            VerificationEmail(user=recipient, url=url, token=token)
        )

    ctx.after_response(send)


def verification_link(ctx: RequestContext, token: str, callback_url: str) -> str:
    return (
        f"{ctx.auth.url}/verify-email?token={token}"
        f"&callbackURL={encode_uri_component(callback_url or '/')}"
    )


async def _send(
    ctx: RequestContext, options: EmailVerification, user: User, callback_url: str
) -> None:
    token = create_verification_token(ctx.auth.secret, user, options)
    url = verification_link(ctx, token, callback_url)
    await options.send_verification_email(VerificationEmail(user=user, url=url, token=token))


def _options(ctx: RequestContext) -> EmailVerification:
    options = ctx.auth.email_verification
    if options is None:
        raise APIError(400, "VERIFICATION_EMAIL_NOT_ENABLED", "Verification email isn't enabled")
    return options


class SendVerificationEmailBody(BaseModel):
    email: Email
    callback_url: Annotated[str, Field(alias="callbackURL")] = ""


async def _send_verification_email(ctx: RequestContext) -> dict[str, bool]:
    options = _options(ctx)
    body = ctx.parse_body(SendVerificationEmailBody)
    email = body.email.lower()
    current = await read_session(ctx)
    if current is None:
        # The answer is the same whether or not there is an account to send to.
        record = await ctx.auth.adapter.find_one("user", [Where("email", email)])
        if record is not None and not record["email_verified"]:
            send_after_response(ctx, options, User.model_validate(record), body.callback_url)
    else:
        if current.user.email != email:
            raise APIError(400, "EMAIL_MISMATCH", "Email mismatch")
        if current.user.email_verified:
            raise APIError(400, "EMAIL_ALREADY_VERIFIED", "Email is already verified")
        # A signed-in user may learn that sending failed.
        if await may_email(ctx, "verification", current.user.email):
            await _send(ctx, options, current.user, body.callback_url)
    return {"status": True}


_Fail = Callable[[str, str], Redirect]


async def _change_address(
    ctx: RequestContext, claims: _Claims, new_email: str, callback_url: str, fail: _Fail
) -> object:
    """Handle a token from `POST /change-email`."""
    if claims.request_type not in (CONFIRM_OLD_ADDRESS, _VERIFY_NEW_ADDRESS):
        return fail("INVALID_TOKEN", "Invalid token")
    if claims.user_id is None or claims.link_id is None:
        return fail("INVALID_TOKEN", "Invalid token")
    record = await ctx.auth.adapter.find_one("user", [Where("id", claims.user_id)])
    if record is None:
        return fail("USER_NOT_FOUND", "User not found")
    user = User.model_validate(record)
    email = claims.email.lower()
    if user.email != email:  # The address has changed since the token was made.
        return fail("INVALID_TOKEN", "Invalid token")
    current = await read_session(ctx)
    if current is not None and current.user.id != user.id:
        return fail("INVALID_USER", "Invalid user")

    new_email = new_email.lower()
    options = ctx.auth.email_verification
    if claims.request_type == CONFIRM_OLD_ADDRESS:
        if options is None:
            return fail("INVALID_TOKEN", "Invalid token")
        # One link is used up and the next one is recorded in the same step.
        async with ctx.auth.adapter.transaction() as transaction:
            if not await consume_email_change_link(transaction, user.id, claims.link_id):
                return fail("INVALID_TOKEN", "Invalid token")
            link_id = await create_email_change_link(transaction, user.id, options.expires_in)
        send_new_address_after_response(
            ctx, options, user, new_email, callback_url, link_id=link_id
        )
        return Redirect(callback_url) if callback_url else {"status": True}

    try:
        async with ctx.auth.adapter.transaction() as transaction:
            if not await consume_email_change_link(transaction, user.id, claims.link_id):
                return fail("INVALID_TOKEN", "Invalid token")
            updated = await transaction.update(
                "user",
                [Where("id", user.id), Where("email", email)],
                {"email": new_email, "updated_at": datetime.now(UTC)},
            )
            # Password reset links that went to the old address stop working.
            await transaction.delete_many("verification", [Where("value", user.id)])
            await revoke_email_change_links(transaction, user.id)
    except UniqueViolationError:  # Another account took the address in the meantime.
        return fail(
            "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL", "User already exists. Use another email."
        )
    if updated is None:
        return fail("INVALID_TOKEN", "Invalid token")
    changed = User.model_validate(updated)
    if changed.email_verified and options is not None and options.after_email_verification:
        await options.after_email_verification(changed)
    return Redirect(callback_url) if callback_url else {"status": True, "user": changed}


async def _verify_email(ctx: RequestContext) -> object:
    # `GET` requests pass the origin checks, so the redirect has to be checked here.
    ctx.auth.origins.check_redirects(ctx.request, None)
    callback_url = ctx.request.query.get("callbackURL", "")

    def fail(code: str, message: str) -> Redirect:
        if not callback_url:
            raise APIError(401, code, message)
        return Redirect(add_query_parameter(callback_url, "error", code))

    try:
        payload = jwt.decode(  # pyright: ignore[reportUnknownMemberType]
            ctx.request.query.get("token", ""),
            ctx.auth.secret,
            algorithms=[_ALGORITHM],
            options={"require": ["exp"]},
        )
        claims = _Claims.model_validate(payload)
    except jwt.ExpiredSignatureError:
        return fail("TOKEN_EXPIRED", "Token expired")
    except (jwt.InvalidTokenError, ValidationError):
        return fail("INVALID_TOKEN", "Invalid token")
    if claims.update_to is not None:
        return await _change_address(ctx, claims, claims.update_to, callback_url, fail)

    done = Redirect(callback_url) if callback_url else {"status": True, "user": None}
    email = claims.email.lower()
    record = await ctx.auth.adapter.find_one("user", [Where("email", email)])
    if record is None:
        return fail("USER_NOT_FOUND", "User not found")
    user_id = str(record["id"])
    if claims.user_id is not None and claims.user_id != user_id:
        return fail("INVALID_TOKEN", "Invalid token")

    # Only the request that changes the value goes on, so a link signs in at most once.
    updated = await ctx.auth.adapter.update(
        "user",
        [Where("id", user_id), Where("email", email), Where("email_verified", False)],
        {"email_verified": True, "updated_at": datetime.now(UTC)},
    )
    if updated is None:
        return done
    user = User.model_validate(updated)
    options = ctx.auth.email_verification
    if options is not None:
        if options.after_email_verification is not None:
            await options.after_email_verification(user)
        # A banned user gets the address verified, and no session.
        if options.auto_sign_in_after_verification and not user.is_banned:
            current = await read_session(ctx)
            if current is None or current.user.email != email:
                await start_session(ctx, user.id, remember=True)
    return done


EMAIL_VERIFICATION_ENDPOINTS = (
    Endpoint(
        "POST", "/send-verification-email", _send_verification_email, SendVerificationEmailBody
    ),
    Endpoint("GET", "/verify-email", _verify_email),
)
