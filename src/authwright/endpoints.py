"""Building blocks for endpoints. They may change until plugins are supported."""

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import TYPE_CHECKING, Any, TypeVar

from pydantic import BaseModel, ValidationError
from pydantic_core import from_json

from authwright.adapter import Adapter
from authwright.cookies import CookieSettings, parse_cookies
from authwright.http import APIError, AuthRequest
from authwright.options import (
    Admin,
    ApiKeys,
    ChangeEmail,
    DeleteUser,
    EmailPassword,
    EmailVerification,
    SessionOptions,
)
from authwright.origins import TrustedOrigins
from authwright.rate_limit import RateLimiter

if TYPE_CHECKING:  # `social` imports this module.
    from authwright.social import SocialProvider

_Body = TypeVar("_Body", bound=BaseModel)


@dataclass(frozen=True, slots=True)
class AuthContext:
    """What every endpoint shares."""

    adapter: Adapter
    cookies: CookieSettings
    session: SessionOptions
    email_password: EmailPassword | None
    email_verification: EmailVerification | None
    change_email: ChangeEmail | None
    delete_user: DeleteUser | None
    api_keys: ApiKeys | None
    admin: Admin | None
    limits: RateLimiter
    social_providers: Mapping[str, "SocialProvider"]
    origins: TrustedOrigins
    secret: str = field(repr=False)
    url: str
    """The public address of the authentication routes."""


@dataclass(frozen=True, slots=True)
class Redirect:
    """Returned by a handler to send the browser somewhere else."""

    url: str


class RequestContext:
    """One request and the headers collected for its response."""

    def __init__(
        self, auth: AuthContext, request: AuthRequest, path_params: Mapping[str, str] | None = None
    ) -> None:
        self.path_params = path_params or {}
        self.auth = auth
        self.request = request
        self.response_headers: list[tuple[str, str]] = []
        self.background: list[Callable[[], Awaitable[None]]] = []
        self._cookies = parse_cookies(request.headers.get("cookie", ""))

    def after_response(self, task: Callable[[], Awaitable[None]]) -> None:
        """Run `task` once the response has been sent."""
        self.background.append(task)

    def signed_cookie(self, name: str) -> str | None:
        return self.auth.cookies.read_signed(self._cookies, name)

    def set_signed_cookie(self, name: str, value: str, *, max_age: timedelta | None) -> None:
        self._set_cookie(self.auth.cookies.set_signed(name, value, max_age=max_age))

    def expire_cookie(self, name: str) -> None:
        self._set_cookie(self.auth.cookies.expire(name))

    def _set_cookie(self, header: str) -> None:
        self.response_headers.append(("set-cookie", header))

    def new_user_fields(self) -> dict[str, Any]:
        """What the admin options add to a user who is created."""
        admin = self.auth.admin
        return {} if admin is None else {"role": admin.default_role, "banned": False}

    def json(self) -> object:
        """Return the decoded body, or `None` if there is none."""
        if not self.request.body:
            return None
        content_type = self.request.headers.get("content-type", "")
        # Browsers send HTML forms to other sites without asking, but not JSON.
        if content_type.partition(";")[0].strip().lower() != "application/json":
            raise APIError(
                415, "UNSUPPORTED_MEDIA_TYPE", "The Content-Type must be application/json"
            )
        try:
            # Unlike the json module, this rejects lone surrogates, which databases cannot store.
            return from_json(self.request.body, allow_inf_nan=False)
        except ValueError:
            raise APIError(400, "BAD_REQUEST", "Invalid JSON in request body") from None

    def parse_body(self, model: type[_Body]) -> _Body:
        body = self.json()
        if not isinstance(body, dict):
            raise APIError(400, "VALIDATION_ERROR", "[body] Input should be an object")
        try:
            return model.model_validate(body, strict=True)
        except ValidationError as error:
            # Only the location and the reason: the input can be a password.
            problems = [
                f"[{'.'.join(['body', *map(str, item['loc'])])}] {item['msg']}"
                for item in error.errors(include_url=False, include_input=False)
            ]
            raise APIError(400, "VALIDATION_ERROR", "; ".join(problems)) from None


@dataclass(frozen=True, slots=True)
class Endpoint:
    method: str
    path: str
    """The path after the base path, such as `/get-session`. `{name}` matches one part."""
    handler: Callable[[RequestContext], Awaitable[object]] = field(repr=False)
    """Returns the value to send as JSON."""
    body: type[BaseModel] | None = None
    """Describes the body in the API documentation. The handler validates it."""
    signs_in: bool = False
    """Whether it can sign a browser in, which needs a stricter origin check."""

    def match(self, path: str) -> dict[str, str] | None:
        """Return the parameters in `path`, or `None` if it is not for this endpoint."""
        expected, parts = self.path.split("/"), path.split("/")
        if len(expected) != len(parts):
            return None
        params: dict[str, str] = {}
        for wanted, part in zip(expected, parts, strict=True):
            if wanted.startswith("{") and part:
                params[wanted[1:-1]] = part
            elif wanted != part:
                return None
        return params
