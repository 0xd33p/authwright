"""The entry point of authwright."""

import logging
from collections.abc import Sequence
from datetime import timedelta
from typing import cast
from urllib.parse import urlsplit

from pydantic_core import to_json

from authwright import admin as admin_actions
from authwright.accounts import ACCOUNT_ENDPOINTS
from authwright.adapter import Adapter, Where
from authwright.admin import ADMIN_ENDPOINTS
from authwright.api_keys import (
    API_KEY_ENDPOINTS,
    rate_limit_fields,
    read_key,
    verify_key,
)
from authwright.cookies import CookieSettings
from authwright.delete_user import DELETE_USER_ENDPOINTS
from authwright.email_password import EMAIL_PASSWORD_ENDPOINTS
from authwright.email_verification import EMAIL_VERIFICATION_ENDPOINTS
from authwright.endpoints import AuthContext, Endpoint, Redirect, RequestContext
from authwright.http import APIError, AuthRequest, AuthResponse
from authwright.models import ApiKeyUser, AuthSession
from authwright.options import (
    Admin,
    ApiKeys,
    ChangeEmail,
    DeleteUser,
    EmailPassword,
    EmailVerification,
    RateLimitOptions,
    RateLimitRule,
    SessionOptions,
)
from authwright.origins import SAFE_METHODS, TrustedOrigins
from authwright.password_change import PASSWORD_CHANGE_ENDPOINTS
from authwright.password_reset import PASSWORD_RESET_ENDPOINTS
from authwright.rate_limit import RateLimiter
from authwright.redirects import to_location_header
from authwright.sessions import SESSION_ENDPOINTS, read_session
from authwright.social import SOCIAL_ENDPOINTS, SocialProvider
from authwright.user import USER_ENDPOINTS

logger = logging.getLogger(__name__)

_MIN_SECRET_LENGTH = 32
_TOO_MANY_REQUESTS = to_json({"message": "Too many requests. Please try again later."})


def _contains_nul(value: object) -> bool:
    """Look for a NUL character in every string of a decoded request."""
    # A list of values to visit, because a body can be nested deeply.
    values = [value]
    while values:
        item = values.pop()
        if isinstance(item, str):
            if "\0" in item:
                return True
        elif isinstance(item, dict):
            mapping = cast("dict[object, object]", item)
            values += [*mapping.keys(), *mapping.values()]
        elif isinstance(item, list | tuple):
            values += cast("list[object]", item)
    return False


class Auth:
    """Configuration and request handling, independent of any web framework.

    `base_url` is the public origin of the API. Cookies are `Secure` if it uses HTTPS.
    `host_prefixed_cookies` names them `__Host-`, so that other subdomains cannot set them.
    Email and password sign-in is off unless `email_password` is set. `social_providers` lists
    services such as Google that users can sign in with. `api_keys` lets users create keys for
    scripts and other programs. `admin` turns on roles and bans.
    `trusted_origins` lists other sites, such as a frontend, that may send requests and be
    redirected to. It accepts `*` and `?` wildcards. The origin of `base_url` is always trusted.
    Requests to the authentication routes are rate limited unless `rate_limit` turns it off.
    A body over `max_body_size` bytes is refused.
    """

    def __init__(
        self,
        *,
        secret: str,
        base_url: str,
        adapter: Adapter,
        base_path: str = "/api/auth",
        cookie_prefix: str = "better-auth",
        host_prefixed_cookies: bool = False,
        email_password: EmailPassword | None = None,
        email_verification: EmailVerification | None = None,
        change_email: ChangeEmail | None = None,
        delete_user: DeleteUser | None = None,
        social_providers: Sequence[SocialProvider] = (),
        api_keys: ApiKeys | None = None,
        admin: Admin | None = None,
        session: SessionOptions | None = None,
        trusted_origins: Sequence[str] = (),
        rate_limit: RateLimitOptions | None = None,
        max_body_size: int = 64 * 1024,
    ) -> None:
        if len(secret) < _MIN_SECRET_LENGTH:
            raise ValueError(f"secret must have at least {_MIN_SECRET_LENGTH} characters")
        url = urlsplit(base_url)
        if url.scheme not in ("http", "https") or not url.hostname:
            raise ValueError("base_url must start with http:// or https://")
        if url.path not in ("", "/") or url.query or url.fragment or "@" in url.netloc:
            raise ValueError("base_url must be an origin. Set the path with base_path")
        if not base_path.startswith("/") or base_path.endswith("/"):
            raise ValueError("base_path must start with a slash and not end with one")

        if max_body_size < 1:
            raise ValueError("max_body_size must be at least 1")

        providers = {provider.id: provider for provider in social_providers}
        if len(providers) != len(social_providers):
            raise ValueError("Each social provider can be listed only once")

        self.base_path = base_path
        self.max_body_size = max_body_size
        self._rate_limiter = RateLimiter(rate_limit or RateLimitOptions(), adapter)
        self.context = AuthContext(
            adapter=adapter,
            cookies=CookieSettings(
                secret=secret,
                prefix=cookie_prefix,
                secure=url.scheme == "https",
                host_only=host_prefixed_cookies,
            ),
            session=session or SessionOptions(),
            email_password=email_password,
            email_verification=email_verification,
            change_email=change_email,
            delete_user=delete_user,
            social_providers=providers,
            api_keys=api_keys,
            admin=admin,
            limits=self._rate_limiter,
            secret=secret,
            url=f"{url.scheme}://{url.netloc}{base_path}",
            origins=TrustedOrigins(f"{url.scheme}://{url.netloc}", trusted_origins),
        )
        endpoints = (
            *SESSION_ENDPOINTS,
            *EMAIL_PASSWORD_ENDPOINTS,
            *EMAIL_VERIFICATION_ENDPOINTS,
            *PASSWORD_RESET_ENDPOINTS,
            *PASSWORD_CHANGE_ENDPOINTS,
            *USER_ENDPOINTS,
            *DELETE_USER_ENDPOINTS,
            *SOCIAL_ENDPOINTS,
            *ACCOUNT_ENDPOINTS,
            *(API_KEY_ENDPOINTS if api_keys else ()),
            *(ADMIN_ENDPOINTS if admin else ()),
        )
        self.endpoints = {(item.method, item.path): item for item in endpoints}

    async def handle(self, request: AuthRequest) -> AuthResponse:
        """Answer a request to one of the authentication routes."""
        found = self._find_endpoint(request)
        if found is None:
            return AuthResponse(404)
        endpoint, path_params = found

        ctx = RequestContext(self.context, request, path_params)
        origins = self.context.origins
        try:
            retry_after = await self._rate_limiter.check(endpoint.path, request.client_ip)
            if retry_after is not None:
                headers = [
                    ("content-type", "application/json"),
                    ("x-retry-after", str(retry_after)),
                ]
                return AuthResponse(429, headers, _TOO_MANY_REQUESTS)
            if len(request.body) > self.max_body_size:
                raise APIError(413, "PAYLOAD_TOO_LARGE", "The request body is too large")
            # Where the request comes from is checked before anything in it is read.
            if endpoint.signs_in:
                origins.check_sign_in_request(request)
            else:
                origins.check_request(request)
            data = ctx.json()  # Reject a malformed body even if the endpoint does not read it.
            # PostgreSQL cannot store or compare text with this character.
            if _contains_nul((data, dict(request.query), path_params)):
                raise APIError(400, "BAD_REQUEST", "Input must not contain NUL characters")
            if request.method not in SAFE_METHODS:
                origins.check_redirects(request, data)
            result = await endpoint.handler(ctx)
            if isinstance(result, Redirect):
                location = ("location", to_location_header(result.url))
                return AuthResponse(
                    302, [*ctx.response_headers, location], background=tuple(ctx.background)
                )
            status, body = 200, to_json(result)
        except APIError as error:
            status = error.status
            if error.retry_after is not None:
                wait = str(error.retry_after)
                ctx.response_headers += [("retry-after", wait), ("x-retry-after", wait)]
            body = to_json({"code": error.code, "message": error.message})
        except Exception:
            logger.exception("%s %s failed", endpoint.method, endpoint.path)
            return AuthResponse(500)
        headers = [*ctx.response_headers, ("content-type", "application/json")]
        return AuthResponse(status, headers, body, tuple(ctx.background))

    def _find_endpoint(self, request: AuthRequest) -> tuple[Endpoint, dict[str, str]] | None:
        if not request.path.startswith(f"{self.base_path}/"):
            return None
        path = request.path.removeprefix(self.base_path)
        for endpoint in self.endpoints.values():
            if endpoint.method == request.method:
                params = endpoint.match(path)
                if params is not None:
                    return endpoint, params
        return None

    def check_origin(self, request: AuthRequest) -> None:
        """Protect the application's own routes from cross-site requests.

        Raises `APIError` if a request that can change something carries cookies and comes from
        a site that is not trusted. `GET`, `HEAD` and `OPTIONS` always pass.
        """
        self.context.origins.check_request(request)

    async def get_session(self, request: AuthRequest) -> AuthSession | None:
        """Return who sent a request to the application's own routes, or `None`.

        This only reads. `GET /get-session` is what extends a session.
        """
        return await read_session(RequestContext(self.context, request))

    async def get_api_key_user(self, request: AuthRequest) -> ApiKeyUser | None:
        """Return who sent a request with an API key to the application's own routes.

        The key is read from `Authorization: Bearer` or `x-api-key`. Each call counts toward
        the rate limit of the key, so call it once for a request. Raises `APIError` 429 when
        the key is over its limit.
        """
        key = read_key(request.headers)
        return await self.verify_api_key(key) if key else None

    async def verify_api_key(self, key: str) -> ApiKeyUser | None:
        """Like `get_api_key_user`, for a key that arrived some other way."""
        if self.context.api_keys is None:
            raise RuntimeError("API keys are off. Set api_keys on Auth")
        return await verify_key(self.context.adapter, key)

    async def set_api_key_rate_limit(self, key_id: str, limit: RateLimitRule | None) -> bool:
        """Give one key its own limit, or none. Return whether the key exists.

        Only server code can do this. Check who may before calling it.
        """
        data = rate_limit_fields(limit) | {"request_count": 0, "last_request": None}
        record = await self.context.adapter.update("api_key", [Where("id", key_id)], data)
        return record is not None

    async def ban_user(
        self, user_id: str, *, reason: str | None = None, expires_in: timedelta | None = None
    ) -> bool:
        """Ban a user, end every session and refuse the API keys. Return whether they exist.

        Only server code can call these methods. Check who may before calling them.
        """
        self._require_admin()
        return (
            await admin_actions.ban(self.context.adapter, user_id, reason, expires_in) is not None
        )

    async def unban_user(self, user_id: str) -> bool:
        self._require_admin()
        return await admin_actions.unban(self.context.adapter, user_id) is not None

    async def set_role(self, user_id: str, role: str | list[str]) -> bool:
        """Give a user one role or several, from `Admin.roles`. This makes the first admin."""
        joined = admin_actions.join_roles(self._require_admin(), role)
        return await admin_actions.change_role(self.context.adapter, user_id, joined) is not None

    def _require_admin(self) -> Admin:
        if self.context.admin is None:
            raise RuntimeError("Roles and bans are off. Set admin on Auth")
        return self.context.admin
