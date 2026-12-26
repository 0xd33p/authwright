"""PostgreSQL cannot hold a NUL character, so no route may pass one to the database."""

import json
from collections.abc import Mapping

import pytest

from authwright import (
    Auth,
    ChangeEmail,
    DeleteUser,
    EmailPassword,
    EmailVerification,
    PasswordResetEmail,
    RateLimitOptions,
    VerificationEmail,
)
from authwright.adapter import Adapter
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

ORIGIN = "https://api.example.com"
NUL = "a\x00b"
NEW_USER = {"name": "Ada", "email": "ada@example.com", "password": "password123"}


async def _send(message: VerificationEmail | PasswordResetEmail) -> None:
    pass


def make_auth(adapter: Adapter) -> Auth:
    return Auth(
        secret="a-secret-that-is-long-enough-for-tests",
        base_url=ORIGIN,
        adapter=adapter,
        email_password=EmailPassword(send_reset_password=_send),
        email_verification=EmailVerification(send_verification_email=_send),
        change_email=ChangeEmail(),
        delete_user=DeleteUser(),
        rate_limit=RateLimitOptions(enabled=False),
    )


async def call(
    auth: Auth,
    method: str,
    path: str,
    body: object = None,
    *,
    query: Mapping[str, str] | None = None,
    cookie: str = "",
    agent: str = "",
) -> AuthResponse:
    headers = {"content-type": "application/json", "origin": ORIGIN, "user-agent": agent}
    if cookie:
        headers["cookie"] = cookie
    content = b"" if body is None else json.dumps(body).encode()
    request = AuthRequest(method, f"/api/auth{path}", headers, query or {}, content)
    return await auth.handle(request)


async def signed_in(auth: Auth) -> str:
    response = await call(auth, "POST", "/sign-up/email", NEW_USER)
    return next(value for name, value in response.headers if name == "set-cookie").split(";")[0]


def refused(response: AuthResponse) -> bool:
    return response.status == 400 and b"NUL" in response.body


async def test_every_route_refuses_it(adapter: Adapter) -> None:
    auth = make_auth(adapter)
    cookie = await signed_in(auth)

    for method, path in auth.endpoints:
        path = path.replace("{token}", "token")
        response = await call(auth, method, path, query={"token": NUL}, cookie=cookie)
        assert refused(response), (method, path, "query")
        if method == "POST":
            response = await call(auth, method, path, {"nested": [{"x": NUL}]}, cookie=cookie)
            assert refused(response), (method, path, "body")


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/sign-up/email", NEW_USER | {"email": "eve@example.com", "name": NUL}),
        ("/update-user", {"name": NUL}),
        ("/update-user", {NUL: "value"}),
        ("/reset-password", {"token": NUL, "newPassword": "a-new-password"}),
        ("/revoke-session", {"token": NUL}),
    ],
)
async def test_values_that_reached_the_database(
    path: str, body: dict[str, str], adapter: Adapter
) -> None:
    auth = make_auth(adapter)
    cookie = await signed_in(auth)

    assert refused(await call(auth, "POST", path, body, cookie=cookie))
    assert await adapter.count("user") == 1


async def test_a_path_parameter_is_checked() -> None:
    auth = make_auth(MemoryAdapter())

    response = await call(auth, "GET", f"/reset-password/{NUL}", query={"callbackURL": "/new"})

    assert refused(response)


async def test_it_is_removed_from_the_user_agent(adapter: Adapter) -> None:
    auth = make_auth(adapter)

    response = await call(auth, "POST", "/sign-up/email", NEW_USER, agent=NUL)

    assert response.status == 200
    row = await adapter.find_one("session", [])
    assert row is not None
    assert row["user_agent"] == "ab"
