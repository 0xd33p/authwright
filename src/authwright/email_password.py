"""Sign-up and sign-in with an email address and a password."""

import logging
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

from authwright.account_limits import count_attempt, may_email, remember_device
from authwright.adapter import UniqueViolationError, Where
from authwright.credentials import find_credential_account
from authwright.email_verification import send_after_response
from authwright.emails import EMAIL_PATTERN, Email
from authwright.endpoints import Endpoint, RequestContext
from authwright.http import APIError
from authwright.models import MAX_IMAGE_LENGTH, MAX_NAME_LENGTH, Account, User
from authwright.options import EmailPassword
from authwright.redirects import to_location_header
from authwright.sessions import create_session, set_session_cookies, start_session

logger = logging.getLogger(__name__)


class SignUpBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    name: Annotated[str, Field(max_length=MAX_NAME_LENGTH)]
    email: Email
    password: Annotated[str, Field(min_length=1, repr=False)]
    image: Annotated[str, Field(max_length=MAX_IMAGE_LENGTH)] = ""
    remember_me: bool = True
    callback_url: Annotated[str, Field(alias="callbackURL")] = ""


def _length(password: str) -> int:
    # JavaScript counts UTF-16 units, so an emoji counts as two.
    return len(password.encode("utf-16-le")) // 2


def check_password_length(options: EmailPassword, password: str) -> None:
    if _length(password) < options.min_password_length:
        raise APIError(400, "PASSWORD_TOO_SHORT", "Password too short")
    check_password_not_too_long(options, password)


def check_password_not_too_long(options: EmailPassword, password: str) -> None:
    if _length(password) > options.max_password_length:
        raise APIError(400, "PASSWORD_TOO_LONG", "Password too long")


def _user_exists() -> APIError:
    return APIError(
        422,
        "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL",
        "User already exists. Use another email.",
    )


async def _sign_up(ctx: RequestContext) -> dict[str, object]:
    body = ctx.parse_body(SignUpBody)
    options = ctx.auth.email_password
    if options is None or not options.allow_sign_up:
        raise APIError(
            400, "EMAIL_PASSWORD_SIGN_UP_DISABLED", "Email and password sign up is not enabled"
        )
    check_password_length(options, body.password)

    user = User(name=body.name, email=body.email, image=body.image or None, **ctx.new_user_fields())
    existing = await ctx.auth.adapter.find_one("user", [Where("email", user.email)])
    if existing is not None:
        if options.require_email_verification:
            # Take as long as for a new account, so that timing does not reveal this one.
            await options.hasher.hash(body.password)
        return _sign_up_of_existing_user(ctx, options, user, User.model_validate(existing))

    # Hash before the transaction, so that it stays short.
    password_hash = await options.hasher.hash(body.password)
    session = None
    try:
        async with ctx.auth.adapter.transaction() as transaction:
            try:
                await transaction.create("user", user.to_record())
            except UniqueViolationError:  # Another request took the address in the meantime.
                raise _EmailTaken from None
            except Exception as error:
                logger.exception("Could not create the user")
                raise APIError(422, "FAILED_TO_CREATE_USER", "Failed to create user") from error
            account = Account(
                user_id=user.id,
                provider_id="credential",
                account_id=user.id,
                password=password_hash,
            )
            await transaction.create("account", account.to_record())
            if not options.require_email_verification:
                session = await create_session(ctx, transaction, user.id, remember=body.remember_me)
    except _EmailTaken:
        record = await ctx.auth.adapter.find_one("user", [Where("email", user.email)])
        winner = User.model_validate(record) if record is not None else None
        return _sign_up_of_existing_user(ctx, options, user, winner)

    verification = ctx.auth.email_verification
    if verification is not None:
        send = verification.send_on_sign_up
        if options.require_email_verification if send is None else send:
            send_after_response(ctx, verification, user, body.callback_url)
    if session is None:
        return {"token": None, "user": user}
    set_session_cookies(ctx, session, remember=body.remember_me)
    remember_device(ctx, user.id, password_hash)
    return {"token": session.token, "user": user}


class _EmailTaken(Exception):
    pass


def _sign_up_of_existing_user(
    ctx: RequestContext, options: EmailPassword, attempted: User, existing: User | None
) -> dict[str, object]:
    if not options.require_email_verification:
        raise _user_exists()
    # Answer as for a new account, so that the response does not reveal that this one exists.
    notify = options.on_existing_user_sign_up
    if notify is not None and existing is not None:

        async def tell_the_owner() -> None:
            if await may_email(ctx, "existing-account", existing.email):
                await notify(existing)

        ctx.after_response(tell_the_owner)
    return {"token": None, "user": attempted}


class SignInBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    email: str
    password: Annotated[str, Field(repr=False)]
    remember_me: bool = True
    callback_url: Annotated[str, Field(alias="callbackURL")] = ""


async def _sign_in(ctx: RequestContext) -> dict[str, object]:
    body = ctx.parse_body(SignInBody)
    options = ctx.auth.email_password
    if options is None:
        raise APIError(400, "EMAIL_PASSWORD_DISABLED", "Email and password is not enabled")
    if not EMAIL_PATTERN.fullmatch(body.email):
        raise APIError(400, "INVALID_EMAIL", "Invalid email")
    check_password_not_too_long(options, body.password)

    user = await _check_credentials(ctx, options, body.email.lower(), body.password)
    if user is None:
        # One answer for every reason, so it does not reveal whether the account exists.
        raise APIError(401, "INVALID_EMAIL_OR_PASSWORD", "Invalid email or password")

    if options.require_email_verification and not user.email_verified:
        verification = ctx.auth.email_verification
        if verification is not None and verification.send_on_sign_in:
            send_after_response(ctx, verification, user, body.callback_url)
        raise APIError(403, "EMAIL_NOT_VERIFIED", "Email not verified")

    session = await start_session(ctx, user.id, remember=body.remember_me)
    result: dict[str, object] = {"redirect": False, "token": session.token, "user": user}
    if body.callback_url:
        # The JavaScript client goes to this address.
        result |= {"redirect": True, "url": body.callback_url}
        ctx.response_headers.append(("location", to_location_header(body.callback_url)))
    return result


async def _check_credentials(
    ctx: RequestContext, options: EmailPassword, email: str, password: str
) -> User | None:
    user = await ctx.auth.adapter.find_one("user", [Where("email", email)])
    stored_hash = None
    if user is not None:
        account = await find_credential_account(ctx.auth.adapter, str(user["id"]))
        stored_hash = account.password if account is not None else None
    user_id = None if user is None else str(user["id"])
    # An unknown address is counted too, so that the answer is the same.
    attempt = await count_attempt(
        ctx, bucket=f"sign-in:{email}", user_id=user_id, password_hash=stored_hash
    )
    if user is None or not stored_hash:
        # Take as long as a real check, so timing does not reveal it either.
        await options.hasher.hash(password)
        return None
    if not await options.hasher.verify(password, stored_hash):
        return None
    await attempt.succeeded()
    remember_device(ctx, str(user["id"]), stored_hash)
    return User.model_validate(user)


EMAIL_PASSWORD_ENDPOINTS = (
    Endpoint("POST", "/sign-up/email", _sign_up, SignUpBody, signs_in=True),
    Endpoint("POST", "/sign-in/email", _sign_in, SignInBody, signs_in=True),
)
