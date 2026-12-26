"""Sign-in with an account at another service, through the OAuth authorization code flow."""

import base64
import hashlib
import hmac
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from pydantic.alias_generators import to_camel

from authwright._ids import generate_id
from authwright.accounts import lock_user
from authwright.adapter import Operations, UniqueViolationError, Where
from authwright.emails import EMAIL_PATTERN
from authwright.endpoints import Endpoint, Redirect, RequestContext
from authwright.http import APIError
from authwright.models import (
    MAX_IMAGE_LENGTH,
    MAX_NAME_LENGTH,
    Account,
    User,
    Verification,
)
from authwright.redirects import add_query_parameter, to_location_header
from authwright.sessions import (
    read_session,
    require_fresh_session,
    require_session,
    start_session,
)

logger = logging.getLogger(__name__)

_STATE_EXPIRES_IN = timedelta(minutes=10)
_STATE_COOKIE_MAX_AGE = timedelta(minutes=5)
_ERROR_CODE = re.compile(r"[a-z0-9_]{1,64}")
_Text = Annotated[str, Field(max_length=256)]


class ProviderError(Exception):
    """The provider did not confirm who the user is."""


@dataclass(frozen=True, slots=True, kw_only=True)
class OAuthTokens:
    access_token: str | None = field(default=None, repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    id_token: str | None = field(default=None, repr=False)
    access_token_expires_at: datetime | None = None
    scope: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class OAuthProfile:
    account_id: str
    """The ID the provider gives the user. It never changes, unlike the email address."""
    email: str
    email_verified: bool
    name: str
    image: str | None = None


class SocialProvider(Protocol):
    """One service that users can sign in with."""

    @property
    def id(self) -> str: ...

    @property
    def disable_sign_up(self) -> bool: ...

    def authorization_url(
        self,
        *,
        state: str,
        code_challenge: str,
        nonce: str,
        redirect_uri: str,
        scopes: Sequence[str],
        login_hint: str,
    ) -> str: ...

    async def exchange_code(
        self, *, code: str, code_verifier: str, nonce: str, redirect_uri: str
    ) -> tuple[OAuthTokens, OAuthProfile]:
        """Trade the code for tokens and the user's profile. Raise `ProviderError`."""
        ...


class SocialSignInBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    provider: _Text
    callback_url: Annotated[str, Field(alias="callbackURL", max_length=2048)] = ""
    error_callback_url: Annotated[str, Field(alias="errorCallbackURL", max_length=2048)] = ""
    new_user_callback_url: Annotated[str, Field(alias="newUserCallbackURL", max_length=2048)] = ""
    disable_redirect: bool = False
    scopes: Annotated[list[_Text], Field(max_length=20)] = []
    login_hint: _Text = ""


class _State(BaseModel):
    """What the server remembers while the user is at the provider."""

    provider: str
    callback_url: str
    error_url: str
    new_user_url: str
    code_verifier: str = Field(repr=False)
    nonce: str = Field(repr=False)
    link_user_id: str | None = None
    """Set when a signed-in user is adding this account, instead of signing in."""


def _identifier(state: str) -> str:
    return f"oauth-state:{state}"


def _redirect_uri(ctx: RequestContext, provider: SocialProvider) -> str:
    return f"{ctx.auth.url}/callback/{provider.id}"


def _code_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


async def _sign_in_social(ctx: RequestContext) -> dict[str, object]:
    return await _start(ctx, link_user_id=None)


async def _link_social(ctx: RequestContext) -> dict[str, object]:
    current = await require_session(ctx)
    # A linked account is another way in, which outlives this session.
    require_fresh_session(ctx, current)
    return await _start(ctx, link_user_id=current.user.id)


async def _start(ctx: RequestContext, *, link_user_id: str | None) -> dict[str, object]:
    raw = ctx.json()
    if isinstance(raw, dict) and "idToken" in raw:
        # Refused rather than ignored, so that the client does not get a redirect instead.
        raise APIError(404, "ID_TOKEN_NOT_SUPPORTED", "id_token not supported")
    body = ctx.parse_body(SocialSignInBody)
    provider = ctx.auth.social_providers.get(body.provider)
    if provider is None:
        raise APIError(404, "PROVIDER_NOT_FOUND", "Provider not found")

    state = generate_id(32)
    data = _State(
        provider=provider.id,
        callback_url=body.callback_url or "/",
        error_url=body.error_callback_url or "/",
        new_user_url=body.new_user_callback_url,
        code_verifier=generate_id(128),
        nonce=generate_id(32),
        link_user_id=link_user_id,
    )
    now = datetime.now(UTC)
    await ctx.auth.adapter.delete_many("verification", [Where("expires_at", now, "lt")])
    record = Verification(
        identifier=_identifier(state),
        value=data.model_dump_json(),
        expires_at=now + _STATE_EXPIRES_IN,
    )
    await ctx.auth.adapter.create("verification", record.to_record())
    # Ties the flow to this browser, so nobody can finish a sign-in that another one started.
    ctx.set_signed_cookie(ctx.auth.cookies.state, state, max_age=_STATE_COOKIE_MAX_AGE)

    url = provider.authorization_url(
        state=state,
        code_challenge=_code_challenge(data.code_verifier),
        nonce=data.nonce,
        redirect_uri=_redirect_uri(ctx, provider),
        scopes=body.scopes,
        login_hint=body.login_hint,
    )
    if not body.disable_redirect:
        ctx.response_headers.append(("location", to_location_header(url)))
    return {"url": url, "redirect": not body.disable_redirect}


async def _consume_state(ctx: RequestContext) -> _State | None:
    """Return what was saved for this browser's `state`. It works once."""
    state = ctx.request.query.get("state", "")
    expected = ctx.signed_cookie(ctx.auth.cookies.state)
    # The cookie is checked first, so that another browser cannot use up the state.
    if not state or expected is None or not hmac.compare_digest(state.encode(), expected.encode()):
        return None
    ctx.expire_cookie(ctx.auth.cookies.state)
    record = await ctx.auth.adapter.consume_one(
        "verification",
        [
            Where("identifier", _identifier(state)),
            Where("expires_at", datetime.now(UTC), "gt"),
        ],
    )
    if record is None:
        return None
    try:
        return _State.model_validate_json(str(record["value"]))
    except ValidationError:
        return None


class _Refused(Exception):
    """Ends the sign-in. The code goes to the application's error page."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _error_redirect(url: str, code: str) -> Redirect:
    return Redirect(add_query_parameter(url, "error", code))


async def _callback(ctx: RequestContext) -> Redirect:
    ctx.response_headers.append(("cache-control", "no-store"))
    state = await _consume_state(ctx)
    if state is None:
        return _error_redirect("/", "state_mismatch")
    try:
        if state.link_user_id is not None:
            await _finish_link(ctx, state, state.link_user_id)
            return Redirect(state.callback_url)
        is_new, user = await _finish_sign_in(ctx, state)
    except _Refused as refused:
        logger.warning("Refused a social sign-in: %s", refused.code)
        return _error_redirect(state.error_url, refused.code)
    try:
        await start_session(ctx, user.id, remember=True)
    except APIError as error:
        if error.code != "BANNED_USER":
            raise
        return _error_redirect(state.error_url, "banned")
    return Redirect((state.new_user_url if is_new else "") or state.callback_url)


async def _ask_provider(
    ctx: RequestContext, state: _State
) -> tuple[SocialProvider, OAuthTokens, OAuthProfile, str]:
    """Return what the provider says about who came back, and the address in lower case."""
    provider = ctx.auth.social_providers.get(ctx.path_params["id"])
    if provider is None or provider.id != state.provider:
        raise _Refused("oauth_provider_not_found")
    if error := ctx.request.query.get("error", ""):
        # Anyone can write this address, so only pass on what looks like an error code.
        raise _Refused(error if _ERROR_CODE.fullmatch(error) else "oauth_error")
    code = ctx.request.query.get("code", "")
    if not code:
        raise _Refused("no_code")
    try:
        tokens, profile = await provider.exchange_code(
            code=code,
            code_verifier=state.code_verifier,
            nonce=state.nonce,
            redirect_uri=_redirect_uri(ctx, provider),
        )
    except ProviderError as error:
        logger.warning("%s sign-in failed: %s", provider.id, error)
        raise _Refused("unable_to_get_user_info") from None

    email = profile.email.lower()
    if not EMAIL_PATTERN.fullmatch(email) or "\0" in profile.account_id:
        raise _Refused("unable_to_get_user_info")

    return provider, tokens, profile, email


async def _finish_sign_in(ctx: RequestContext, state: _State) -> tuple[bool, User]:
    """Return the user to sign in, and whether it is new."""
    provider, tokens, profile, email = await _ask_provider(ctx, state)
    try:
        return await _find_or_create_user(ctx, provider, tokens, profile, email)
    except UniqueViolationError:  # Another request created this user in the meantime.
        return await _find_or_create_user(ctx, provider, tokens, profile, email)


async def _finish_link(ctx: RequestContext, state: _State, user_id: str) -> None:
    provider, tokens, profile, email = await _ask_provider(ctx, state)
    # The browser has to be signed in as the same user still: not signed out, not banned,
    # and not someone else by now.
    current = await read_session(ctx)
    if current is None or current.user.id != user_id:
        raise _Refused("unable_to_link_account")
    if not profile.email_verified:
        raise _Refused("unable_to_link_account")
    if email != current.user.email:
        raise _Refused("email_does_not_match")
    if not await _add_account(ctx, user_id, provider, tokens, profile):
        raise _Refused("account_already_linked_to_different_user")


async def _add_account(
    ctx: RequestContext,
    user_id: str,
    provider: SocialProvider,
    tokens: OAuthTokens,
    profile: OAuthProfile,
) -> bool:
    """Link the account at the provider to the user. Return `False` if another user has it."""
    async with ctx.auth.adapter.transaction() as transaction:
        # So that two requests that finish together do not save the account twice.
        await lock_user(transaction, user_id)
        linked = await transaction.find_one(
            "account",
            [Where("provider_id", provider.id), Where("account_id", profile.account_id)],
        )
        if linked is None:
            await transaction.create("account", _new_account(user_id, provider, tokens, profile))
        elif linked["user_id"] == user_id:
            await _save_tokens(transaction, str(linked["id"]), tokens)
        return linked is None or linked["user_id"] == user_id


async def _find_or_create_user(
    ctx: RequestContext,
    provider: SocialProvider,
    tokens: OAuthTokens,
    profile: OAuthProfile,
    email: str,
) -> tuple[bool, User]:
    adapter = ctx.auth.adapter
    linked = await adapter.find_one(
        "account",
        [Where("provider_id", provider.id), Where("account_id", profile.account_id)],
    )
    if linked is not None:
        record = await adapter.find_one("user", [Where("id", str(linked["user_id"]))])
        if record is None:
            raise _Refused("unable_to_link_account")
        await _save_tokens(adapter, str(linked["id"]), tokens)
        return False, User.model_validate(record)

    record = await adapter.find_one("user", [Where("email", email)])
    if record is not None:
        user = User.model_validate(record)
        # Both sides must have proved the address. An unverified account here may have been
        # registered by someone else, who would keep its password after the link.
        if not (profile.email_verified and user.email_verified):
            raise _Refused("account_not_linked")
        if user.is_banned:  # Nor does a banned user get another way to sign in.
            raise _Refused("banned")
        if not await _add_account(ctx, user.id, provider, tokens, profile):
            raise _Refused("account_not_linked")
        return False, user

    # A new account for an unproven address would block, or later share, the owner's account.
    if not profile.email_verified:
        raise _Refused("email_not_verified")
    if provider.disable_sign_up:
        raise _Refused("signup_disabled")
    image = profile.image if profile.image and len(profile.image) <= MAX_IMAGE_LENGTH else None
    user = User(
        name=profile.name.replace("\0", "")[:MAX_NAME_LENGTH],
        email=email,
        email_verified=True,
        image=image.replace("\0", "") if image else None,
        **ctx.new_user_fields(),
    )
    async with adapter.transaction() as transaction:
        await transaction.create("user", user.to_record())
        await transaction.create("account", _new_account(user.id, provider, tokens, profile))
    return True, user


def _new_account(
    user_id: str, provider: SocialProvider, tokens: OAuthTokens, profile: OAuthProfile
) -> dict[str, object]:
    account = Account(
        user_id=user_id,
        provider_id=provider.id,
        account_id=profile.account_id,
        access_token=tokens.access_token,
        refresh_token=tokens.refresh_token,
        id_token=tokens.id_token,
        access_token_expires_at=tokens.access_token_expires_at,
        scope=tokens.scope,
    )
    return account.to_record()


async def _save_tokens(operations: Operations, account_id: str, tokens: OAuthTokens) -> None:
    changes: dict[str, object] = {
        "access_token": tokens.access_token,
        "refresh_token": tokens.refresh_token,
        "id_token": tokens.id_token,
        "access_token_expires_at": tokens.access_token_expires_at,
        "scope": tokens.scope,
    }
    # Google sends a refresh token only the first time, so keep the one already stored.
    changes = {name: value for name, value in changes.items() if value is not None}
    changes["updated_at"] = datetime.now(UTC)
    await operations.update("account", [Where("id", account_id)], changes)


SOCIAL_ENDPOINTS = (
    Endpoint("POST", "/link-social", _link_social, SocialSignInBody),
    Endpoint("POST", "/sign-in/social", _sign_in_social, SocialSignInBody, signs_in=True),
    # A browser arrives here from the provider, so the request is cross-site by design.
    Endpoint("GET", "/callback/{id}", _callback),
)
