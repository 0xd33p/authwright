"""Sign-up and sign-in with an email address and a password."""

import logging
import re
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel
from pydantic_core import PydanticCustomError

from authwright.adapter import UniqueViolationError, Where
from authwright.endpoints import Endpoint, RequestContext
from authwright.http import APIError
from authwright.models import Account, User
from authwright.options import EmailPassword
from authwright.redirects import check_callback_url, to_location_header
from authwright.sessions import create_session, set_session_cookies, start_session

logger = logging.getLogger(__name__)

# The rule better-auth uses, from Zod.
_EMAIL = re.compile(
    r"(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]"
    r"@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}"
)


def _check_email(value: str) -> str:
    if not _EMAIL.fullmatch(value):
        raise PydanticCustomError("email", "Invalid email address")
    return value


class SignUpBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    name: str
    email: Annotated[str, AfterValidator(_check_email)]
    password: Annotated[str, Field(min_length=1, repr=False)]
    image: str = ""
    remember_me: bool = True


def _length(password: str) -> int:
    # JavaScript counts UTF-16 units, so an emoji counts as two.
    return len(password.encode("utf-16-le")) // 2


def _check_password_length(options: EmailPassword, password: str) -> None:
    if _length(password) < options.min_password_length:
        raise APIError(400, "PASSWORD_TOO_SHORT", "Password too short")
    _check_password_not_too_long(options, password)


def _check_password_not_too_long(options: EmailPassword, password: str) -> None:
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
    _check_password_length(options, body.password)

    user = User(name=body.name, email=body.email, image=body.image or None)
    if await ctx.auth.adapter.find_one("user", [Where("email", user.email)]):
        raise _user_exists()
    # Hash before the transaction, so that it stays short.
    password_hash = await options.hasher.hash(body.password)

    async with ctx.auth.adapter.transaction() as transaction:
        try:
            await transaction.create("user", user.to_record())
        except UniqueViolationError:  # Another request took the address in the meantime.
            raise _user_exists() from None
        except Exception as error:
            logger.exception("Could not create the user")
            raise APIError(422, "FAILED_TO_CREATE_USER", "Failed to create user") from error
        account = Account(
            user_id=user.id, provider_id="credential", account_id=user.id, password=password_hash
        )
        await transaction.create("account", account.to_record())
        session = await create_session(ctx, transaction, user.id, remember=body.remember_me)
    set_session_cookies(ctx, session, remember=body.remember_me)
    return {"token": session.token, "user": user}


class SignInBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    email: str
    password: Annotated[str, Field(repr=False)]
    remember_me: bool = True
    callback_url: Annotated[str, Field(alias="callbackURL")] = ""


async def _sign_in(ctx: RequestContext) -> dict[str, object]:
    body = ctx.parse_body(SignInBody)
    check_callback_url(body.callback_url)
    options = ctx.auth.email_password
    if options is None:
        raise APIError(400, "EMAIL_PASSWORD_DISABLED", "Email and password is not enabled")
    if not _EMAIL.fullmatch(body.email):
        raise APIError(400, "INVALID_EMAIL", "Invalid email")
    _check_password_not_too_long(options, body.password)

    user = await _check_credentials(ctx, options, body.email.lower(), body.password)
    if user is None:
        # One answer for every reason, so it does not reveal whether the account exists.
        raise APIError(401, "INVALID_EMAIL_OR_PASSWORD", "Invalid email or password")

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
        user_id = str(user["id"])
        account = await ctx.auth.adapter.find_one(
            "account",
            [
                Where("user_id", user_id),
                Where("provider_id", "credential"),
                Where("account_id", user_id),
            ],
        )
        stored_hash = account["password"] if account is not None else None
    if user is None or not stored_hash:
        # Take as long as a real check, so timing does not reveal it either.
        await options.hasher.hash(password)
        return None
    if not await options.hasher.verify(password, str(stored_hash)):
        return None
    return User.model_validate(user)


EMAIL_PASSWORD_ENDPOINTS = (
    Endpoint("POST", "/sign-up/email", _sign_up, SignUpBody),
    Endpoint("POST", "/sign-in/email", _sign_in, SignInBody),
)
