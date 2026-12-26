import json
from collections.abc import AsyncGenerator, MutableMapping
from typing import Any

import pytest
from fastapi import Depends, FastAPI, WebSocket
from httpx import ASGITransport, AsyncClient

from authwright import Auth, EmailPassword
from authwright.fastapi import FastAPIAuth
from authwright.http import APIError, AuthRequest
from authwright.memory import MemoryAdapter
from authwright.origins import TrustedOrigins

SECRET = "0123456789abcdef0123456789abcdef"
API = "https://api.example.com"
APP = "https://app.example.com"
EVIL = "https://evil.example"
USER = {"name": "Ada", "email": "ada@example.com", "password": "password123"}


@pytest.mark.parametrize(
    ("pattern", "url"),
    [
        (APP, APP),
        (APP, f"{APP}/dashboard?next=https://evil.example"),
        (APP, "HTTPS://App.Example.Com:443/x"),
        (f"{APP}/", APP),
        ("http://localhost:3000", "http://localhost:3000/page"),
        ("*.example.com", "http://a.example.com"),
        ("*.example.com", "https://a.b.example.com/path"),
        ("https://*.example.com", "https://a.example.com"),
        ("https://app-?.example.com", "https://app-1.example.com"),
        ("http://192.168.*.*", "http://192.168.1.20"),
        ("http://localhost:*", "http://localhost:5173"),
    ],
)
def test_trusted_urls(pattern: str, url: str) -> None:
    assert TrustedOrigins(API, [pattern]).trusts(url)


@pytest.mark.parametrize(
    ("pattern", "url"),
    [
        (APP, "http://app.example.com"),
        (APP, "https://app.example.com:444"),
        (APP, "https://app.example.com.evil.example"),
        (APP, "https://evil.example/https://app.example.com"),
        (APP, "https://app.example.com@evil.example"),
        (APP, "https://evil.example@app.example.com"),
        # A browser reads the backslash as a slash, so the host is evil.example.
        (APP, "https://evil.example\\@app.example.com"),
        (APP, "https:\\\\app.example.com"),
        (APP, "https:app.example.com"),
        (APP, "//app.example.com"),
        (APP, "https://app.example.com\n"),
        (APP, " https://app.example.com"),
        (APP, "https://app.example.com:99999"),
        (APP, "javascript://app.example.com/%0aalert(1)"),
        (APP, "https://xn--pp-7ia.example.com"),
        (APP, "https://äpp.example.com"),
        ("*.example.com", "https://example.com"),
        ("*.example.com", "https://evilexample.com"),
        ("*.example.com", "https://evil.example/.example.com"),
        ("*.example.com", "https://evil.example?.example.com"),
        ("https://*.example.com", "http://a.example.com"),
        ("http://192.168.*.*", "http://192.168.evil.example"),
        ("http://10.*", "http://10.evil.example"),
    ],
)
def test_other_urls(pattern: str, url: str) -> None:
    assert not TrustedOrigins(API, [pattern]).trusts(url)


@pytest.mark.parametrize(
    "value",
    ["", "example.com", "https://", "https://a.com/path", "myapp://", "ftp://a.com", "*/x"],
)
def test_invalid_patterns_are_rejected(value: str) -> None:
    with pytest.raises(ValueError, match="Invalid trusted origin"):
        TrustedOrigins(API, [value])


def test_a_single_string_is_rejected() -> None:
    with pytest.raises(ValueError, match="must be a list"):
        TrustedOrigins(API, APP)


def make_auth() -> Auth:
    return Auth(
        secret=SECRET,
        base_url=API,
        adapter=MemoryAdapter(),
        email_password=EmailPassword(),
        trusted_origins=[APP],
    )


async def send(
    path: str, headers: dict[str, str], body: dict[str, Any] | None = None
) -> tuple[int, str | None]:
    """Return the status and the error code."""
    response = await make_auth().handle(
        AuthRequest(
            "POST",
            f"/api/auth{path}",
            headers={"content-type": "application/json", **headers},
            body=json.dumps(body or {}).encode(),
        )
    )
    answer: dict[str, str] = json.loads(response.body) or {}
    return response.status, answer.get("code")


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({}, (403, "MISSING_OR_NULL_ORIGIN")),
        ({"origin": "null"}, (403, "MISSING_OR_NULL_ORIGIN")),
        ({"origin": "null", "sec-fetch-site": "cross-site"}, (403, "MISSING_OR_NULL_ORIGIN")),
        ({"origin": EVIL}, (403, "INVALID_ORIGIN")),
        ({"referer": f"{EVIL}/page"}, (403, "INVALID_ORIGIN")),
        ({"origin": EVIL, "referer": APP}, (403, "INVALID_ORIGIN")),
        ({"origin": API}, (200, None)),
        ({"origin": APP}, (200, None)),
        ({"referer": f"{APP}/page"}, (200, None)),
        ({"origin": "null", "sec-fetch-site": "same-origin"}, (200, None)),
    ],
)
async def test_requests_with_cookies(
    headers: dict[str, str], expected: tuple[int, str | None]
) -> None:
    assert await send("/sign-out", {"cookie": "a=b", **headers}) == expected


async def test_requests_without_cookies_cannot_be_forged() -> None:
    assert await send("/sign-out", {"origin": EVIL}) == (200, None)


BLOCKED = (403, "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED")


@pytest.mark.parametrize("path", ["/sign-up/email", "/sign-in/email"])
@pytest.mark.parametrize(
    ("headers", "refusal"),
    [
        ({"sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate"}, BLOCKED),
        ({"sec-fetch-site": "cross-site", "sec-fetch-mode": "cors"}, "MISSING_OR_NULL_ORIGIN"),
        ({"sec-fetch-site": "cross-site", "origin": EVIL}, "INVALID_ORIGIN"),
        ({"origin": EVIL}, "INVALID_ORIGIN"),
        ({"cookie": "a=b"}, "MISSING_OR_NULL_ORIGIN"),
    ],
)
async def test_another_site_cannot_sign_a_browser_in(
    path: str, headers: dict[str, str], refusal: str | tuple[int, str]
) -> None:
    expected = refusal if isinstance(refusal, tuple) else (403, refusal)
    assert await send(path, headers, USER) == expected


@pytest.mark.parametrize(
    "headers",
    [
        {},  # Not a browser.
        {"origin": APP},
        {"sec-fetch-site": "same-site", "sec-fetch-mode": "cors", "origin": APP},
    ],
)
async def test_sign_up_from_a_trusted_place(headers: dict[str, str]) -> None:
    assert await send("/sign-up/email", headers, USER) == (200, None)


@pytest.mark.parametrize(
    ("field", "code"),
    [
        ("callbackURL", "INVALID_CALLBACK_URL"),
        ("redirectTo", "INVALID_REDIRECT_URL"),
        ("errorCallbackURL", "INVALID_ERROR_CALLBACK_URL"),
        ("newUserCallbackURL", "INVALID_NEW_USER_CALLBACK_URL"),
    ],
)
async def test_redirects_to_other_sites_are_refused(field: str, code: str) -> None:
    assert await send("/sign-up/email", {}, USER | {field: f"{EVIL}/x"}) == (403, code)
    assert await send("/sign-up/email", {}, USER | {field: "//evil.example"}) == (403, code)
    assert await send("/sign-up/email", {}, USER | {field: f"{APP}/x"}) == (200, None)
    assert await send("/sign-up/email", {}, USER | {field: "/x"}) == (200, None)


async def test_a_callback_url_in_the_query_is_checked() -> None:
    response = await make_auth().handle(
        AuthRequest("POST", "/api/auth/sign-out", query={"callbackURL": EVIL})
    )

    assert response.status == 403


def make_app() -> FastAPI:
    auth = FastAPIAuth(make_auth())
    app = FastAPI()
    app.include_router(auth.router)

    @app.api_route(
        "/things", methods=["GET", "POST"], dependencies=[Depends(auth.require_trusted_origin)]
    )
    async def things() -> str:
        return "ok"

    @app.websocket("/ws", dependencies=[Depends(auth.require_trusted_origin)])
    async def ws(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_text("ok")
        await websocket.close()

    return app


@pytest.fixture
async def client() -> AsyncGenerator[AsyncClient]:
    async with AsyncClient(transport=ASGITransport(make_app()), base_url=API) as client:
        yield client


async def test_another_site_cannot_sign_a_user_out(client: AsyncClient) -> None:
    await client.post("/api/auth/sign-up/email", json=USER)

    response = await client.post("/api/auth/sign-out", json={}, headers={"Origin": EVIL})

    assert response.status_code == 403
    assert "set-cookie" not in response.headers
    assert (await client.get("/api/auth/get-session")).json() is not None


async def test_sign_in_can_redirect_to_a_trusted_frontend(client: AsyncClient) -> None:
    await client.post("/api/auth/sign-up/email", json=USER)
    client.cookies.clear()

    response = await client.post(
        "/api/auth/sign-in/email", json=USER | {"callbackURL": f"{APP}/home"}
    )

    assert response.status_code == 200
    assert response.headers["location"] == f"{APP}/home"


async def test_the_application_can_protect_its_own_routes(client: AsyncClient) -> None:
    cookie = {"Cookie": "a=b"}

    assert (await client.post("/things", headers=cookie)).status_code == 403
    assert (await client.post("/things", headers=cookie | {"Origin": EVIL})).status_code == 403
    assert (await client.post("/things", headers=cookie | {"Origin": APP})).status_code == 200
    assert (await client.get("/things", headers=cookie | {"Origin": EVIL})).status_code == 200
    assert (await client.post("/things", headers={"Origin": EVIL})).status_code == 200


async def open_websocket(app: FastAPI, origin: str) -> list[str]:
    """Return the types of the messages the server answers with."""
    scope = {
        "type": "websocket",
        "path": "/ws",
        "query_string": b"",
        "headers": [(b"cookie", b"a=b"), (b"origin", origin.encode())],
        "subprotocols": [],
    }
    sent: list[str] = []

    async def receive() -> dict[str, str]:
        return {"type": "websocket.connect"}

    async def send(message: MutableMapping[str, Any]) -> None:
        sent.append(message["type"])

    await app(scope, receive, send)
    return sent


async def test_websockets_from_other_sites_are_refused() -> None:
    app = make_app()

    assert "websocket.accept" in await open_websocket(app, APP)
    assert "websocket.accept" not in await open_websocket(app, EVIL)


def test_the_application_check_raises_api_errors() -> None:
    request = AuthRequest("DELETE", "/things", {"cookie": "a=b", "origin": EVIL})

    with pytest.raises(APIError, match="Invalid origin"):
        make_auth().check_origin(request)
