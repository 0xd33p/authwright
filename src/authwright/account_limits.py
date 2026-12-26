"""Limits per account and per recipient, whatever address the requests come from.

A limit per account would let anyone lock its owner out by guessing. So a browser that has
used the password before carries a signed cookie, and is counted apart from everyone else.
Someone on a new browser proves ownership with a password reset, which also sets the cookie.
"""

import hashlib
import hmac
from datetime import timedelta

from authwright._ids import generate_id
from authwright.endpoints import RequestContext
from authwright.http import APIError

_DEVICE_COOKIE_AGE = timedelta(days=180)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _fingerprint(ctx: RequestContext, password_hash: str) -> str:
    """Ties the cookie to the password, so that a new password ends every older cookie."""
    message = f"known-device:{password_hash}".encode()
    return hmac.new(ctx.auth.secret.encode(), message, hashlib.sha256).hexdigest()[:32]


def _device(ctx: RequestContext, user_id: str, password_hash: str) -> str | None:
    """Return the ID of this browser, if it has used this password of this user."""
    value = ctx.signed_cookie(ctx.auth.cookies.known_device)
    parts = (value or "").split("!")
    if len(parts) != 3 or parts[0] != user_id:
        return None
    if not hmac.compare_digest(parts[2].encode(), _fingerprint(ctx, password_hash).encode()):
        return None
    return parts[1]


def remember_device(ctx: RequestContext, user_id: str, password_hash: str) -> None:
    """Call once the browser has shown that it may use this password."""
    if not ctx.auth.limits.limits_accounts:
        return
    device = _device(ctx, user_id, password_hash) or generate_id()
    value = f"{user_id}!{device}!{_fingerprint(ctx, password_hash)}"
    ctx.set_signed_cookie(ctx.auth.cookies.known_device, value, max_age=_DEVICE_COOKIE_AGE)


class Attempt:
    """One password check that has been counted."""

    def __init__(self, ctx: RequestContext, key: str) -> None:
        self._ctx = ctx
        self._key = key

    async def succeeded(self) -> None:
        """Take the attempt back, so that only wrong passwords add up."""
        await self._ctx.auth.limits.refund_attempt(self._key)


async def count_attempt(
    ctx: RequestContext,
    *,
    bucket: str,
    user_id: str | None,
    password_hash: str | None,
) -> Attempt:
    """Count a password check before it runs, so that guesses sent together all count.

    `bucket` names who shares the count when the browser is not a known one.
    Raise `APIError` 429 when the count is used up.
    """
    device = None
    if user_id is not None and password_hash:
        device = _device(ctx, user_id, password_hash)
    key = f"device|{_digest(f'{user_id}!{device}')}" if device else f"account|{_digest(bucket)}"
    wait = await ctx.auth.limits.count_attempt(key)
    if wait is not None:
        raise APIError(
            429, "TOO_MANY_REQUESTS", "Too many requests. Please try again later.", retry_after=wait
        )
    return Attempt(ctx, key)


async def may_email(ctx: RequestContext, kind: str, address: str) -> bool:
    """Count an email of one kind to an address. `False` means that it has had enough."""
    key = f"email|{kind}|{_digest(address.lower())}"
    return await ctx.auth.limits.count_email(key) is None
