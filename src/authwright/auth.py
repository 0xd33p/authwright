"""The entry point of authwright."""

import logging
from urllib.parse import urlsplit

from pydantic_core import to_json

from authwright.adapter import Adapter
from authwright.cookies import CookieSettings
from authwright.email_password import EMAIL_PASSWORD_ENDPOINTS
from authwright.endpoints import AuthContext, RequestContext
from authwright.http import APIError, AuthRequest, AuthResponse
from authwright.models import AuthSession
from authwright.options import EmailPassword, SessionOptions
from authwright.sessions import SESSION_ENDPOINTS, read_session

logger = logging.getLogger(__name__)

_MIN_SECRET_LENGTH = 32


class Auth:
    """Configuration and request handling, independent of any web framework.

    `base_url` is the public origin of the API. Cookies are `Secure` if it uses HTTPS.
    Email and password sign-in is off unless `email_password` is set.
    """

    def __init__(
        self,
        *,
        secret: str,
        base_url: str,
        adapter: Adapter,
        base_path: str = "/api/auth",
        cookie_prefix: str = "better-auth",
        email_password: EmailPassword | None = None,
        session: SessionOptions | None = None,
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

        self.base_path = base_path
        self.context = AuthContext(
            adapter=adapter,
            cookies=CookieSettings(
                secret=secret, prefix=cookie_prefix, secure=url.scheme == "https"
            ),
            session=session or SessionOptions(),
            email_password=email_password,
        )
        endpoints = (*SESSION_ENDPOINTS, *EMAIL_PASSWORD_ENDPOINTS)
        self.endpoints = {(item.method, item.path): item for item in endpoints}

    async def handle(self, request: AuthRequest) -> AuthResponse:
        """Answer a request to one of the authentication routes."""
        endpoint = None
        if request.path.startswith(f"{self.base_path}/"):
            path = request.path.removeprefix(self.base_path)
            endpoint = self.endpoints.get((request.method, path))
        if endpoint is None:
            return AuthResponse(404)

        ctx = RequestContext(self.context, request)
        try:
            ctx.json()  # Reject a malformed body even if the endpoint does not read it.
            status, body = 200, to_json(await endpoint.handler(ctx))
        except APIError as error:
            status = error.status
            body = to_json({"code": error.code, "message": error.message})
        except Exception:
            logger.exception("%s %s failed", endpoint.method, endpoint.path)
            return AuthResponse(500)
        return AuthResponse(
            status, [*ctx.response_headers, ("content-type", "application/json")], body
        )

    async def get_session(self, request: AuthRequest) -> AuthSession | None:
        """Return who sent a request to the application's own routes, or `None`.

        This only reads. `GET /get-session` is what extends a session.
        """
        return await read_session(RequestContext(self.context, request))
