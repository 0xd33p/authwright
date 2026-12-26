"""Lets signed-in users edit their profile and move to a new email address."""

from datetime import UTC, datetime
from typing import Annotated, cast

from pydantic import BaseModel, ConfigDict, Field

from authwright.account_limits import may_email
from authwright.adapter import Where
from authwright.email_change_links import create_email_change_link
from authwright.email_verification import (
    CONFIRM_OLD_ADDRESS,
    create_verification_token,
    send_new_address_after_response,
    verification_link,
)
from authwright.emails import Email
from authwright.endpoints import Endpoint, RequestContext
from authwright.http import APIError
from authwright.models import MAX_IMAGE_LENGTH, MAX_NAME_LENGTH
from authwright.options import ChangeEmailConfirmation
from authwright.sessions import require_session


class UpdateUserBody(BaseModel):
    model_config = ConfigDict(extra="ignore")

    # Neither is required. A missing field stays as it is, and `image` can be removed with null.
    name: Annotated[str, Field(max_length=MAX_NAME_LENGTH)] = ""
    image: Annotated[str, Field(max_length=MAX_IMAGE_LENGTH)] | None = None


async def _update_user(ctx: RequestContext) -> dict[str, bool]:
    data = ctx.json()
    if isinstance(data, dict) and cast("dict[str, object]", data).get("email"):
        raise APIError(400, "EMAIL_CAN_NOT_BE_UPDATED", "Email can not be updated")
    body = ctx.parse_body(UpdateUserBody)
    current = await require_session(ctx)
    changes: dict[str, object] = {name: getattr(body, name) for name in body.model_fields_set}
    if not changes:
        raise APIError(400, "NO_FIELDS_TO_UPDATE", "No fields to update")
    changes["updated_at"] = datetime.now(UTC)
    await ctx.auth.adapter.update("user", [Where("id", current.user.id)], changes)
    return {"status": True}


class ChangeEmailBody(BaseModel):
    new_email: Annotated[Email, Field(alias="newEmail")]
    callback_url: Annotated[str, Field(alias="callbackURL")] = ""


async def _change_email(ctx: RequestContext) -> dict[str, bool]:
    body = ctx.parse_body(ChangeEmailBody)
    current = await require_session(ctx)
    options = ctx.auth.change_email
    if options is None:
        raise APIError(400, "CHANGE_EMAIL_DISABLED", "Change email is disabled")
    user = current.user
    new_email = body.new_email.lower()
    if new_email == user.email:
        raise APIError(400, "EMAIL_IS_THE_SAME", "Email is the same")
    verification = ctx.auth.email_verification
    if verification is None:
        raise APIError(400, "VERIFICATION_EMAIL_NOT_ENABLED", "Verification email isn't enabled")

    # Recorded before the response, so that whatever ends links later also ends this one.
    # Recorded for a taken address too, so that both answers take as long.
    link_id = await create_email_change_link(ctx.auth.adapter, user.id, verification.expires_in)
    # A taken address gets the same answer, and no email.
    if await ctx.auth.adapter.find_one("user", [Where("email", new_email)]) is None:
        send = options.send_confirmation
        if send is None or not user.email_verified:
            send_new_address_after_response(
                ctx, verification, user, new_email, body.callback_url, link_id=link_id
            )
        else:
            # The owner of the current address agrees before the new one is asked.
            async def ask_the_owner() -> None:
                token = create_verification_token(
                    ctx.auth.secret,
                    user,
                    verification,
                    update_to=new_email,
                    request_type=CONFIRM_OLD_ADDRESS,
                    link_id=link_id,
                )
                url = verification_link(ctx, token, body.callback_url)
                if not await may_email(ctx, "confirm-change", user.email):
                    return
                await send(
                    ChangeEmailConfirmation(user=user, new_email=new_email, url=url, token=token)
                )

            ctx.after_response(ask_the_owner)
    return {"status": True}


USER_ENDPOINTS = (
    Endpoint("POST", "/update-user", _update_user, UpdateUserBody),
    Endpoint("POST", "/change-email", _change_email, ChangeEmailBody),
)
