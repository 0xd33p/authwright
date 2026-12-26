"""FastAPI integration."""

from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.requests import HTTPConnection
from starlette.background import BackgroundTask

from authwright.auth import Auth
from authwright.endpoints import Endpoint
from authwright.http import APIError, AuthRequest
from authwright.models import ApiKeyUser, AuthSession


class FastAPIAuth:
    """Connects `Auth` to a FastAPI application.

    Include `router` in the application, and use `require_session` or `optional_session`
    with `Depends` in its own routes. Add `require_trusted_origin` to routes that change data.
    """

    def __init__(self, auth: Auth) -> None:
        self._auth = auth
        self.router = APIRouter(prefix=auth.base_path, tags=["auth"])
        for endpoint in auth.endpoints.values():
            self.router.add_api_route(
                endpoint.path,
                self._route(endpoint),
                methods=[endpoint.method],
                name=endpoint.path.strip("/").replace("/", "-").replace("{", "").replace("}", ""),
                response_class=Response,
                openapi_extra=_openapi(endpoint),
            )

    @property
    def auth(self) -> Auth:
        """The wrapped `Auth`, for server code such as `auth.auth.set_role`."""
        return self._auth

    async def require_session(self, connection: HTTPConnection) -> AuthSession:
        """Return the current session, or answer 401 if nobody is signed in."""
        current = await self.optional_session(connection)
        if current is None:
            raise HTTPException(401, "Unauthorized")
        return current

    async def optional_session(self, connection: HTTPConnection) -> AuthSession | None:
        """Return the current session, or `None` if nobody is signed in."""
        return await self._auth.get_session(_convert_request(connection))

    def require_role(self, *roles: str) -> Callable[[HTTPConnection], Awaitable[AuthSession]]:
        """Return a dependency that requires a signed-in user with one of these roles.

        It answers 401 without a session and 403 without the role.
        """
        if not roles:
            raise ValueError("Name at least one role")

        async def dependency(connection: HTTPConnection) -> AuthSession:
            current = await self.require_session(connection)
            if not current.user.has_role(*roles):
                raise HTTPException(403, "Forbidden")
            return current

        return dependency

    async def require_api_key(self, connection: HTTPConnection) -> ApiKeyUser:
        """Return the key and user of the request, or answer 401. Answer 429 over the limit."""
        try:
            current = await self._auth.get_api_key_user(_convert_request(connection))
        except APIError as error:
            headers = {"Retry-After": str(error.retry_after)} if error.retry_after else None
            raise HTTPException(error.status, error.message, headers) from None
        if current is None:
            # One answer for every reason, so it says nothing about the key.
            raise HTTPException(401, "Invalid API key", {"WWW-Authenticate": "Bearer"})
        return current

    async def require_trusted_origin(self, connection: HTTPConnection) -> None:
        """Answer 403 to a cross-site request that carries cookies.

        `GET`, `HEAD` and `OPTIONS` requests pass. WebSocket connections are checked, because
        any site can open one and the browser sends its cookies along.
        """
        request = _convert_request(connection)
        if connection.scope["type"] == "websocket":
            request = replace(request, method="WEBSOCKET")
        try:
            self._auth.check_origin(request)
        except APIError as error:
            raise HTTPException(403, error.message) from None

    def _route(self, endpoint: Endpoint) -> Callable[[Request], Awaitable[Response]]:
        # Built from the endpoint, so it also works in an application with a path prefix.
        template = f"{self._auth.base_path}{endpoint.path}"

        async def route(request: Request) -> Response:
            path = template.format(**request.path_params)
            body = await _read_body(request, self._auth.max_body_size)
            result = await self._auth.handle(_convert_request(request, path=path, body=body))
            background = BackgroundTask(result.run_background) if result.background else None
            response = Response(result.body, result.status, background=background)
            for name, value in result.headers:
                response.headers.append(name, value)
            return response

        return route


async def _read_body(request: Request, limit: int) -> bytes:
    """Read the body, but stop once it is over `limit`, which `Auth.handle` then refuses."""
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            break
    return bytes(body)


def _convert_request(
    connection: HTTPConnection, *, path: str | None = None, body: bytes = b""
) -> AuthRequest:
    headers: dict[str, str] = {}
    for name, value in connection.headers.items():
        if name in headers:
            # HTTP/2 clients may split the Cookie header.
            separator = "; " if name == "cookie" else ", "
            value = f"{headers[name]}{separator}{value}"
        headers[name] = value
    return AuthRequest(
        method=connection.scope.get("method", "GET"),  # Missing for WebSockets.
        path=path or connection.url.path,
        headers=headers,
        query=dict(connection.query_params),
        body=body,
        client_ip=connection.client.host if connection.client else None,
    )


def _openapi(endpoint: Endpoint) -> dict[str, Any] | None:
    result: dict[str, Any] = {}
    parameters = [
        {"name": part[1:-1], "in": "path", "required": True, "schema": {"type": "string"}}
        for part in endpoint.path.split("/")
        if part.startswith("{")
    ]
    if parameters:
        result["parameters"] = parameters
    if endpoint.body is not None:
        content = {"application/json": {"schema": endpoint.body.model_json_schema()}}
        result["requestBody"] = {"required": True, "content": content}
    return result or None
