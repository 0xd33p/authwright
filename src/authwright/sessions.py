"""Session management and its endpoints."""

import logging
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel

from authwright._ids import generate_id
from authwright.adapter import Operations, SortBy, Where
from authwright.bans import refuse_banned_user
from authwright.email_change_links import revoke_email_change_links
from authwright.endpoints import Endpoint, RequestContext
from authwright.http import APIError
from authwright.models import MAX_USER_AGENT_LENGTH, AuthSession, Session, User

logger = logging.getLogger(__name__)

# A session that should not be remembered ends with the browser, or after this time.
_NOT_REMEMBERED_EXPIRES_IN = timedelta(days=1)


async def start_session(ctx: RequestContext, user_id: str, *, remember: bool) -> Session:
    """Sign in a user who has proved who they are."""
    session = await create_session(ctx, ctx.auth.adapter, user_id, remember=remember)
    set_session_cookies(ctx, session, remember=remember)
    return session


async def create_session(
    ctx: RequestContext, operations: Operations, user_id: str, *, remember: bool
) -> Session:
    """Save a session. Set its cookies only once the transaction, if any, is committed.

    Raise `APIError` 403 if the user is banned. Every way of signing in ends here.
    """
    await refuse_banned_user(operations, user_id)
    expires_in = ctx.auth.session.expires_in if remember else _NOT_REMEMBERED_EXPIRES_IN
    session = Session(
        user_id=user_id,
        token=generate_id(),
        expires_at=datetime.now(UTC) + expires_in,
        ip_address=ctx.request.client_ip or "",
        user_agent=ctx.request.headers.get("user-agent", "").replace("\0", "")[
            :MAX_USER_AGENT_LENGTH
        ],
    )
    await operations.create("session", session.to_record())
    return session


def set_session_cookies(ctx: RequestContext, session: Session, *, remember: bool) -> None:
    cookies = ctx.auth.cookies
    max_age = ctx.auth.session.expires_in if remember else None
    ctx.set_signed_cookie(cookies.session_token, session.token, max_age=max_age)
    if not remember:
        ctx.set_signed_cookie(cookies.dont_remember, "true", max_age=None)
    elif ctx.signed_cookie(cookies.dont_remember) is not None:
        ctx.expire_cookie(cookies.dont_remember)


async def read_session(ctx: RequestContext) -> AuthSession | None:
    """Return the session of the request. This never changes the session or its cookie."""
    current = await _find_session(ctx)
    return current if current is not None and not _is_expired(current.session) else None


def clear_session_cookies(ctx: RequestContext) -> None:
    ctx.expire_cookie(ctx.auth.cookies.session_token)
    ctx.expire_cookie(ctx.auth.cookies.dont_remember)


async def _find_session(ctx: RequestContext) -> AuthSession | None:
    token = ctx.signed_cookie(ctx.auth.cookies.session_token)
    if token is None:
        return None
    session = await ctx.auth.adapter.find_one("session", [Where("token", token)])
    if session is None:
        return None
    user = await ctx.auth.adapter.find_one("user", [Where("id", str(session["user_id"]))])
    if user is None:
        return None
    found = User.model_validate(user)
    if found.is_banned:
        return None
    return AuthSession(session=Session.model_validate(session), user=found)


def _is_expired(session: Session) -> bool:
    return session.expires_at <= datetime.now(UTC)


def require_fresh_session(ctx: RequestContext, current: AuthSession) -> None:
    """For changes that give access: the user has to have signed in recently."""
    fresh_age = ctx.auth.session.fresh_age
    if fresh_age and datetime.now(UTC) - current.session.created_at >= fresh_age:
        raise APIError(403, "SESSION_NOT_FRESH", "Session is not fresh")


async def require_session(ctx: RequestContext) -> AuthSession:
    current = await read_session(ctx)
    if current is None:
        raise APIError(401, "UNAUTHORIZED", "Unauthorized")
    return current


async def _get_session(ctx: RequestContext) -> AuthSession | None:
    ctx.response_headers += [("cache-control", "no-store"), ("pragma", "no-cache")]
    try:
        return await _get_and_extend_session(ctx)
    except APIError:
        raise
    except Exception as error:
        logger.exception("Could not get the session")
        raise APIError(500, "FAILED_TO_GET_SESSION", "Failed to get session") from error


async def _get_and_extend_session(ctx: RequestContext) -> AuthSession | None:
    cookies, options = ctx.auth.cookies, ctx.auth.session
    if ctx.signed_cookie(cookies.session_token) is None:
        return None
    current = await _find_session(ctx)
    now = datetime.now(UTC)
    if current is None or _is_expired(current.session):
        clear_session_cookies(ctx)
        if current is not None:
            # The second condition spares a session that another request just extended.
            await ctx.auth.adapter.delete(
                "session",
                [Where("token", current.session.token), Where("expires_at", now, "lte")],
            )
        return None

    extended_at = current.session.expires_at - options.expires_in
    if (
        ctx.signed_cookie(cookies.dont_remember) is not None
        or ctx.request.query.get("disableRefresh")
        or now < extended_at + options.update_age
    ):
        return current

    record = await ctx.auth.adapter.update(
        "session",
        [Where("token", current.session.token)],
        {"expires_at": now + options.expires_in, "updated_at": now},
    )
    if record is None:  # Revoked by another request in the meantime.
        clear_session_cookies(ctx)
        raise APIError(401, "FAILED_TO_GET_SESSION", "Failed to get session")
    session = Session.model_validate(record)
    ctx.set_signed_cookie(cookies.session_token, session.token, max_age=options.expires_in)
    return AuthSession(session=session, user=current.user)


async def _list_sessions(ctx: RequestContext) -> list[Session]:
    current = await require_session(ctx)
    now = datetime.now(UTC)
    fresh_age = ctx.auth.session.fresh_age
    if fresh_age and now - current.session.created_at >= fresh_age:
        raise APIError(403, "SESSION_NOT_FRESH", "Session is not fresh")
    records = await ctx.auth.adapter.find_many(
        "session",
        [Where("user_id", current.user.id), Where("expires_at", now, "gt")],
        sort_by=SortBy("created_at"),
    )
    return [Session.model_validate(record) for record in records]


class RevokeSessionBody(BaseModel):
    token: str


async def _revoke_session(ctx: RequestContext) -> dict[str, bool]:
    token = ctx.parse_body(RevokeSessionBody).token
    current = await require_session(ctx)
    # The answer is the same when nothing matches, so it does not reveal that a token exists.
    async with ctx.auth.adapter.transaction() as transaction:
        await revoke_email_change_links(transaction, current.user.id)
        await transaction.delete(
            "session", [Where("token", token), Where("user_id", current.user.id)]
        )
    if token == current.session.token:
        clear_session_cookies(ctx)
    return {"status": True}


async def _revoke_sessions(ctx: RequestContext) -> dict[str, bool]:
    current = await require_session(ctx)
    async with ctx.auth.adapter.transaction() as transaction:
        await revoke_email_change_links(transaction, current.user.id)
        await transaction.delete_many("session", [Where("user_id", current.user.id)])
    clear_session_cookies(ctx)
    return {"status": True}


async def _revoke_other_sessions(ctx: RequestContext) -> dict[str, bool]:
    current = await require_session(ctx)
    async with ctx.auth.adapter.transaction() as transaction:
        await revoke_email_change_links(transaction, current.user.id)
        await transaction.delete_many(
            "session",
            [Where("user_id", current.user.id), Where("token", current.session.token, "ne")],
        )
    return {"status": True}


async def _sign_out(ctx: RequestContext) -> dict[str, bool]:
    token = ctx.signed_cookie(ctx.auth.cookies.session_token)
    if token is not None:
        try:
            await ctx.auth.adapter.delete("session", [Where("token", token)])
        except Exception:
            # Still clear the cookies, so that the next person at this browser is signed out.
            logger.exception("Could not delete the session")
    clear_session_cookies(ctx)
    return {"success": True}


SESSION_ENDPOINTS = (
    Endpoint("POST", "/sign-out", _sign_out),
    Endpoint("GET", "/get-session", _get_session),
    Endpoint("GET", "/list-sessions", _list_sessions),
    Endpoint("POST", "/revoke-session", _revoke_session, RevokeSessionBody),
    Endpoint("POST", "/revoke-sessions", _revoke_sessions),
    Endpoint("POST", "/revoke-other-sessions", _revoke_other_sessions),
)
