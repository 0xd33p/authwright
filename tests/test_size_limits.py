import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from authwright import Auth, EmailPassword, RateLimitOptions
from authwright.adapter import Adapter
from authwright.fastapi import FastAPIAuth
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
NEW_USER = {"name": "Ada", "email": "ada@example.com", "password": "password123"}


def make_auth(adapter: Adapter | None = None, **kwargs: Any) -> Auth:
    kwargs.setdefault("rate_limit", RateLimitOptions(enabled=False))
    return Auth(
        secret=SECRET,
        base_url=ORIGIN,
        adapter=adapter or MemoryAdapter(),
        email_password=EmailPassword(),
        **kwargs,
    )


async def post(
    auth: Auth, path: str, body: object, *, cookie: str = "", agent: str = ""
) -> AuthResponse:
    headers = {"content-type": "application/json", "origin": ORIGIN, "user-agent": agent}
    if cookie:
        headers["cookie"] = cookie
    content = body if isinstance(body, bytes) else json.dumps(body).encode()
    return await auth.handle(AuthRequest("POST", f"/api/auth{path}", headers=headers, body=content))


def cookie_of(response: AuthResponse) -> str:
    return next(value for name, value in response.headers if name == "set-cookie").split(";")[0]


def code_of(response: AuthResponse) -> tuple[int, str]:
    return response.status, json.loads(response.body)["code"]


def padded(size: int) -> bytes:
    """A sign-up body of exactly `size` bytes."""
    body = json.dumps(NEW_USER).encode()
    return body + b" " * (size - len(body))


async def test_a_body_at_the_limit_is_accepted_and_one_byte_more_is_not() -> None:
    adapter = MemoryAdapter()
    auth = make_auth(adapter)

    too_large = await post(auth, "/sign-up/email", padded(64 * 1024 + 1))

    assert code_of(too_large) == (413, "PAYLOAD_TOO_LARGE")
    assert await adapter.count("user") == 0
    assert (await post(auth, "/sign-up/email", padded(64 * 1024))).status == 200


async def test_large_bodies_still_count_towards_the_rate_limit() -> None:
    auth = make_auth(max_body_size=10, rate_limit=RateLimitOptions())

    statuses = [(await post(auth, "/sign-in/email", NEW_USER)).status for _ in range(4)]

    assert statuses == [413, 413, 413, 429]


def test_the_limit_must_be_positive() -> None:
    with pytest.raises(ValueError, match="max_body_size"):
        make_auth(max_body_size=0)


@pytest.mark.parametrize(
    ("field", "value", "allowed"),
    [
        ("name", "n" * 256, True),
        ("name", "n" * 257, False),
        ("image", "i" * 2048, True),
        ("image", "i" * 2049, False),
        ("email", "a" * 242 + "@example.com", True),
        ("email", "a" * 243 + "@example.com", False),
    ],
)
async def test_fields_at_sign_up(field: str, value: str, allowed: bool, adapter: Adapter) -> None:
    response = await post(make_auth(adapter), "/sign-up/email", NEW_USER | {field: value})

    assert response.status == (200 if allowed else 400)
    assert await adapter.count("user") == int(allowed)


@pytest.mark.parametrize(("field", "limit"), [("name", 256), ("image", 2048)])
async def test_fields_at_update(field: str, limit: int) -> None:
    auth = make_auth()
    cookie = cookie_of(await post(auth, "/sign-up/email", NEW_USER))

    longest = await post(auth, "/update-user", {field: "x" * limit}, cookie=cookie)
    longer = await post(auth, "/update-user", {field: "x" * (limit + 1)}, cookie=cookie)

    assert longest.status == 200
    assert code_of(longer) == (400, "VALIDATION_ERROR")


async def test_a_long_user_agent_is_cut(adapter: Adapter) -> None:
    await post(make_auth(adapter), "/sign-up/email", NEW_USER, agent="u" * 5000)

    row = await adapter.find_one("session", [])
    assert row is not None
    assert row["user_agent"] == "u" * 512


def client() -> httpx.AsyncClient:
    app = FastAPI()
    app.include_router(FastAPIAuth(make_auth(max_body_size=1000)).router)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN)


async def test_fastapi_stops_reading_a_large_body() -> None:
    sent: list[int] = []

    async def chunks() -> AsyncIterator[bytes]:
        for number in range(100):
            sent.append(number)
            yield b" " * 500

    async with client() as http:
        response = await http.post(
            "/api/auth/sign-up/email",
            content=chunks(),
            headers={"content-type": "application/json"},
        )

    assert response.status_code == 413
    assert response.json()["code"] == "PAYLOAD_TOO_LARGE"
    # The third part passes the limit, and nothing after it is read.
    assert len(sent) == 3


async def test_fastapi_accepts_a_small_body_in_parts() -> None:
    body = json.dumps(NEW_USER).encode()

    async def parts() -> AsyncIterator[bytes]:
        yield body[:10]
        yield body[10:]

    async with client() as http:
        response = await http.post(
            "/api/auth/sign-up/email",
            content=parts(),
            headers={"content-type": "application/json"},
        )

    assert response.status_code == 200
