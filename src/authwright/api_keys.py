"""API keys for scripts and other clients that cannot keep a session cookie.

The routes, fields and hashing follow the API key plugin of better-auth. A key only proves
who is calling the application's own routes: it is never accepted by the routes of
authwright, so it cannot manage the account or other keys.
"""

import base64
import hashlib
import string
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal, cast

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

from authwright._ids import generate_id
from authwright.adapter import Adapter, SortBy, Where
from authwright.endpoints import Endpoint, RequestContext
from authwright.http import APIError
from authwright.models import ApiKey, ApiKeyUser, AuthSession, User
from authwright.options import ApiKeys, RateLimitRule
from authwright.sessions import require_session

_KEY_LENGTH = 64
_ALPHABET = string.ascii_letters
# Longer than any key that can be issued, so anything longer is not worth hashing.
_MAX_KEY_LENGTH = 256
_START_LENGTH = 6
_MAX_NAME_LENGTH = 32
_MIN_EXPIRES_IN = timedelta(days=1)
_MAX_EXPIRES_IN = timedelta(days=365)
_MODEL = "api_key"
_CONFIG_ID = "default"
# Only the server may set these.
_SERVER_ONLY = (
    "remaining",
    "refillAmount",
    "refillInterval",
    "rateLimitEnabled",
    "rateLimitTimeWindow",
    "rateLimitMax",
    "permissions",
)
_SORT_FIELDS = {
    "name": "name",
    "createdAt": "created_at",
    "updatedAt": "updated_at",
    "expiresAt": "expires_at",
    "lastRequest": "last_request",
}

_Prefix = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]+$", max_length=32)]


def hash_key(key: str) -> str:
    """Return what is stored for a key. It is the hash that better-auth uses."""
    digest = hashlib.sha256(key.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def read_key(headers: Mapping[str, str]) -> str | None:
    """Return the key sent as `Authorization: Bearer` or `x-api-key`."""
    scheme, _, token = headers.get("authorization", "").strip().partition(" ")
    if scheme.lower() == "bearer" and token.strip():
        return token.strip()
    return headers.get("x-api-key", "").strip() or None


async def verify_key(adapter: Adapter, key: str) -> ApiKeyUser | None:
    """Return the owner of a key that may be used now, and count this use.

    Raise `APIError` 429 if the key is over its rate limit.
    """
    if not key or len(key) > _MAX_KEY_LENGTH:
        return None
    hashed = hash_key(key)
    # Every write is conditional. If another request changed the row first, read it again.
    while True:
        record = await adapter.find_one(_MODEL, [Where("key", hashed)])
        if record is None:
            return None
        stored = ApiKey.model_validate(record)
        now = datetime.now(UTC)
        if not stored.enabled or (stored.expires_at is not None and stored.expires_at <= now):
            return None
        user = await adapter.find_one("user", [Where("id", stored.reference_id)])
        if user is None:
            return None
        owner = User.model_validate(user)
        if owner.is_banned:
            return None
        used = await _count_use(adapter, stored, now)
        if used is not None:
            return ApiKeyUser(api_key=used, user=owner)


async def _count_use(adapter: Adapter, key: ApiKey, now: datetime) -> ApiKey | None:
    """Apply the key's rate limit and note the use. `None` means to try again."""
    guard = [Where("id", key.id), Where("enabled", True)]
    increment: dict[str, int] = {}
    data: dict[str, object] = {"last_request": now, "updated_at": now}
    limit, window_ms = key.rate_limit_max, key.rate_limit_time_window
    if key.rate_limit_enabled and limit is not None and window_ms is not None:
        window_start = now - timedelta(milliseconds=window_ms)
        if key.last_request is None:
            guard.append(Where("last_request", None))
            data["request_count"] = 1
        elif key.last_request < window_start:
            guard.append(Where("last_request", window_start, "lt"))
            data["request_count"] = 1
        elif key.request_count >= limit:
            wait = key.last_request - window_start
            raise APIError(
                429,
                "RATE_LIMITED",
                "Rate limit exceeded.",
                retry_after=max(1, -(-wait // timedelta(seconds=1))),
            )
        else:
            guard += [
                Where("last_request", window_start, "gte"),
                Where("request_count", limit, "lt"),
            ]
            increment["request_count"] = 1
    record = await adapter.increment_one(_MODEL, guard, increment, data)
    return None if record is None else ApiKey.model_validate(record)


def rate_limit_fields(rule: RateLimitRule | None) -> dict[str, object]:
    return {
        "rate_limit_enabled": rule is not None,
        "rate_limit_max": rule.max if rule else None,
        "rate_limit_time_window": rule.window // timedelta(milliseconds=1) if rule else None,
    }


def _options(ctx: RequestContext) -> ApiKeys:
    options = ctx.auth.api_keys
    if options is None:  # The routes exist only when it is set.
        raise APIError(404, "NOT_FOUND", "Not found")
    return options


def _require_fresh(ctx: RequestContext, current: AuthSession) -> None:
    fresh_age = ctx.auth.session.fresh_age
    if fresh_age and datetime.now(UTC) - current.session.created_at >= fresh_age:
        raise APIError(403, "SESSION_NOT_FRESH", "Session is not fresh")


def _check_name(name: str) -> None:
    if not 1 <= len(name) <= _MAX_NAME_LENGTH:
        raise APIError(
            400, "INVALID_NAME_LENGTH", "The name length is either too large or too small."
        )


def _expiry(seconds: int | float) -> datetime:
    if seconds < _MIN_EXPIRES_IN.total_seconds():
        raise APIError(
            400,
            "EXPIRES_IN_IS_TOO_SMALL",
            "The expiresIn is smaller than the predefined minimum value.",
        )
    if seconds > _MAX_EXPIRES_IN.total_seconds():
        raise APIError(
            400,
            "EXPIRES_IN_IS_TOO_LARGE",
            "The expiresIn is larger than the predefined maximum value.",
        )
    return datetime.now(UTC) + timedelta(seconds=seconds)


def _refuse_server_only(ctx: RequestContext) -> None:
    data = ctx.json()
    if not isinstance(data, dict):
        return
    body = cast("dict[str, object]", data)
    # A client that sends `null` for these asks for nothing.
    if any(body.get(name) is not None for name in _SERVER_ONLY):
        raise APIError(
            400,
            "SERVER_ONLY_PROPERTY",
            "The property you're trying to set can only be set from the server auth instance only.",
        )
    if body.get("userId") is not None:
        raise APIError(401, "UNAUTHORIZED_SESSION", "Unauthorized or invalid session")
    if body.get("organizationId") is not None:
        raise APIError(
            400, "ORGANIZATION_PLUGIN_REQUIRED", "Organization-owned API keys are not available."
        )
    if body.get("metadata") is not None:
        raise APIError(400, "METADATA_DISABLED", "Metadata is disabled.")


def _check_config(config_id: str | None) -> None:
    if config_id not in (None, "", _CONFIG_ID):
        raise APIError(
            400,
            "NO_DEFAULT_API_KEY_CONFIGURATION_FOUND",
            "No default api-key configuration found.",
        )


async def _own_key(ctx: RequestContext, user_id: str, key_id: str) -> ApiKey:
    record = await ctx.auth.adapter.find_one(
        _MODEL, [Where("id", key_id), Where("reference_id", user_id)]
    )
    if record is None:  # Missing and someone else's look the same.
        raise APIError(404, "KEY_NOT_FOUND", "API Key not found")
    return ApiKey.model_validate(record)


class CreateApiKeyBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    config_id: str | None = None
    name: str | None = None
    expires_in: int | float | None = None
    """In seconds."""
    prefix: _Prefix | None = None


async def _create(ctx: RequestContext) -> dict[str, object]:
    _refuse_server_only(ctx)
    body = ctx.parse_body(CreateApiKeyBody)
    current = await require_session(ctx)
    _require_fresh(ctx, current)
    options = _options(ctx)
    _check_config(body.config_id)
    if body.name is not None:
        _check_name(body.name)
    elif options.require_name:
        raise APIError(400, "NAME_REQUIRED", "API Key name is required.")

    if body.expires_in is not None:
        expires_at = _expiry(body.expires_in)
    elif options.default_expires_in is not None:
        expires_at = datetime.now(UTC) + options.default_expires_in
    else:
        expires_at = None
    prefix = body.prefix or options.default_prefix
    key = prefix + generate_id(_KEY_LENGTH, _ALPHABET)
    record = ApiKey(
        config_id=_CONFIG_ID,
        name=body.name,
        start=key[:_START_LENGTH],
        reference_id=current.user.id,
        prefix=prefix or None,
        key=hash_key(key),
        expires_at=expires_at,
    )
    data = record.to_record() | rate_limit_fields(options.rate_limit)
    await ctx.auth.adapter.create(_MODEL, data)
    ctx.response_headers.append(("cache-control", "no-store"))
    # The only time the key is shown.
    return ApiKey.model_validate(data).to_response() | {"key": key}


async def _list(ctx: RequestContext) -> dict[str, object]:
    current = await require_session(ctx)
    query = ctx.request.query
    _check_config(query.get("configId"))
    if query.get("organizationId"):
        raise APIError(
            400, "ORGANIZATION_PLUGIN_REQUIRED", "Organization-owned API keys are not available."
        )
    limit, offset = _count(query, "limit"), _count(query, "offset")
    sort_by = query.get("sortBy") or "createdAt"
    direction: Literal["asc", "desc"] = "desc" if query.get("sortDirection") == "desc" else "asc"
    if sort_by not in _SORT_FIELDS:
        raise APIError(400, "VALIDATION_ERROR", "[query.sortBy] Unknown field")

    owned = [Where("reference_id", current.user.id)]
    records = await ctx.auth.adapter.find_many(
        _MODEL,
        owned,
        sort_by=SortBy(_SORT_FIELDS[sort_by], direction),
        limit=limit,
        offset=offset or 0,
    )
    result: dict[str, object] = {
        "apiKeys": [ApiKey.model_validate(item).to_response() for item in records],
        "total": await ctx.auth.adapter.count(_MODEL, owned),
    }
    if limit is not None:
        result["limit"] = limit
    if offset is not None:
        result["offset"] = offset
    return result


def _count(query: Mapping[str, str], name: str) -> int | None:
    value = query.get(name)
    if value is None:
        return None
    if not (value.isascii() and value.isdigit() and len(value) < 10):
        raise APIError(400, "VALIDATION_ERROR", f"[query.{name}] Input should be a whole number")
    return int(value)


async def _get(ctx: RequestContext) -> dict[str, object]:
    current = await require_session(ctx)
    _check_config(ctx.request.query.get("configId"))
    key = await _own_key(ctx, current.user.id, ctx.request.query.get("id", ""))
    return key.to_response()


class UpdateApiKeyBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    config_id: str | None = None
    key_id: str
    name: str | None = None
    enabled: bool | None = None
    expires_in: int | float | None = None
    """In seconds. `null` removes the expiry."""


async def _update(ctx: RequestContext) -> dict[str, object]:
    _refuse_server_only(ctx)
    body = ctx.parse_body(UpdateApiKeyBody)
    current = await require_session(ctx)
    _options(ctx)
    _check_config(body.config_id)
    changes: dict[str, object] = {}
    if body.name is not None:
        _check_name(body.name)
        changes["name"] = body.name
    if body.enabled is not None:
        changes["enabled"] = body.enabled
    if "expires_in" in body.model_fields_set:
        changes["expires_at"] = None if body.expires_in is None else _expiry(body.expires_in)
    # Turning a key on or making it last longer is like making a new one.
    if body.enabled or "expires_at" in changes:
        _require_fresh(ctx, current)
    key = await _own_key(ctx, current.user.id, body.key_id)
    if not changes:
        raise APIError(400, "NO_VALUES_TO_UPDATE", "No values to update.")
    changes["updated_at"] = datetime.now(UTC)
    record = await ctx.auth.adapter.update(_MODEL, [Where("id", key.id)], changes)
    if record is None:
        raise APIError(404, "KEY_NOT_FOUND", "API Key not found")
    return ApiKey.model_validate(record).to_response()


class DeleteApiKeyBody(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)

    config_id: str | None = None
    key_id: str


async def _delete(ctx: RequestContext) -> dict[str, bool]:
    body = ctx.parse_body(DeleteApiKeyBody)
    current = await require_session(ctx)
    _check_config(body.config_id)
    key = await _own_key(ctx, current.user.id, body.key_id)
    await ctx.auth.adapter.delete(_MODEL, [Where("id", key.id)])
    return {"success": True}


API_KEY_ENDPOINTS = (
    Endpoint("POST", "/api-key/create", _create, CreateApiKeyBody),
    Endpoint("GET", "/api-key/list", _list),
    Endpoint("GET", "/api-key/get", _get),
    Endpoint("POST", "/api-key/update", _update, UpdateApiKeyBody),
    Endpoint("POST", "/api-key/delete", _delete, DeleteApiKeyBody),
)
