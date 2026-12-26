"""Lets users prove that they own their email address."""

from datetime import UTC, datetime
from typing import Annotated

import jwt
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from authwright.adapter import Where
from authwright.emails import Email, encode_uri_component
from authwright.endpoints import Endpoint, Redirect, RequestContext
from authwright.http import APIError
from authwright.models import User
from authwright.options import EmailVerification, VerificationEmail
from authwright.redirects import add_query_parameter
from authwright.sessions import read_session, start_session

_ALGORITHM = "HS256"


def create_verification_token(secret: str, user: User, options: EmailVerification) -> str:
    """Return a token in the format of better-auth."""
    now = int(datetime.now(UTC).timestamp())
    expires_at = now + int(options.expires_in.total_seconds())
    claims = {"email": user.email, "userId": user.id, "iat": now, "exp": expires_at}
    # Untyped only for keys of algorithms that are not used here.
    return jwt.encode(claims, secret, algorithm=_ALGORITHM)  # pyright: ignore[reportUnknownMemberType]


class _Claims(BaseModel):
    model_config = ConfigDict(strict=True)

    email: str
    user_id: Annotated[str | None, Field(alias="userId")] = None
    # Tokens that change an address must not pass as tokens that confirm one.
    update_to: Annotated[str | None, Field(alias="updateTo")] = None


def send_after_response(
    ctx: RequestContext, options: EmailVerification, user: User, callback_url: str
) -> None:
    """Send the email once the response is out, so that the time taken reveals nothing."""

    async def send() -> None:
        await _send(ctx, options, user, callback_url)

    ctx.after_response(send)


async def _send(
    ctx: RequestContext, options: EmailVerification, user: User, callback_url: str
) -> None:
    token = create_verification_token(ctx.auth.secret, user, options)
    url = (
        f"{ctx.auth.url}/verify-email?token={token}"
        f"&callbackURL={encode_uri_component(callback_url or '/')}"
    )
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
        await _send(ctx, options, current.user, body.callback_url)
    return {"status": True}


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
        return fail("INVALID_TOKEN", "Invalid token")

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
        if options.auto_sign_in_after_verification:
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
