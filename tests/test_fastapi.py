import asyncio
import hashlib
from collections.abc import AsyncGenerator
from typing import Annotated, Any

import pytest
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient, Response

from authwright import Auth, AuthSession, EmailPassword, ScryptHasher
from authwright.adapter import Adapter, Where
from authwright.fastapi import FastAPIAuth

SECRET = "0123456789abcdef0123456789abcdef"
SESSION_COOKIE = "__Secure-better-auth.session_token"
REMEMBER_COOKIE = "__Secure-better-auth.dont_remember"
ADA = {"name": "Ada", "email": "Ada@Example.com", "password": "password123"}
SIGN_UP = "/api/auth/sign-up/email"
SIGN_IN = "/api/auth/sign-in/email"
SIGN_OUT = "/api/auth/sign-out"
CREDENTIALS = {"email": "ada@example.com", "password": "password123"}
INVALID = {"code": "INVALID_EMAIL_OR_PASSWORD", "message": "Invalid email or password"}
CLEARED = [
    f"{name}=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax"
    for name in (SESSION_COOKIE, REMEMBER_COOKIE)
]


def session_cookies(response: Response) -> list[str]:
    """The cookies of the session. The browser is marked as known besides."""
    cookies = response.headers.get_list("set-cookie")
    known = [c for c in cookies if c.startswith("__Secure-better-auth.known_device=")]
    assert len(known) == 1 and known[0].endswith(
        "; Max-Age=15552000; Path=/; HttpOnly; Secure; SameSite=Lax"
    )
    return [cookie for cookie in cookies if cookie not in known]


def make_app(adapter: Adapter, email_password: EmailPassword | None) -> FastAPI:
    auth = FastAPIAuth(
        Auth(
            secret=SECRET,
            base_url="https://api.example.com",
            adapter=adapter,
            email_password=email_password,
        )
    )
    app = FastAPI()
    app.include_router(auth.router)

    @app.get("/me")
    async def me(current: Annotated[AuthSession, Depends(auth.require_session)]) -> str:
        return current.user.email

    @app.get("/maybe")
    async def maybe(
        current: Annotated[AuthSession | None, Depends(auth.optional_session)],
    ) -> str | None:
        return current.user.email if current else None

    return app


def make_client(app: FastAPI, **options: Any) -> AsyncClient:
    transport = ASGITransport(app, client=("192.0.2.1", 1234))
    client = AsyncClient(transport=transport, base_url="https://api.example.com", **options)
    client.headers["Origin"] = "https://api.example.com"  # As a browser on this site would.
    return client


@pytest.fixture
def app(adapter: Adapter) -> FastAPI:
    return make_app(adapter, EmailPassword())


@pytest.fixture
async def client(app: FastAPI) -> AsyncGenerator[AsyncClient]:
    async with make_client(app) as client:
        yield client


async def counts(adapter: Adapter) -> list[int]:
    return [await adapter.count(model) for model in ("user", "account", "session")]


async def test_sign_up_signs_the_user_in(adapter: Adapter, client: AsyncClient) -> None:
    assert (await client.get("/me")).status_code == 401
    assert (await client.get("/maybe")).json() is None

    response = await client.post(SIGN_UP, json=ADA, headers={"user-agent": "Test"})

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"token", "user"}
    assert set(body["user"]) == {
        "id",
        "name",
        "email",
        "emailVerified",
        "image",
        "createdAt",
        "updatedAt",
    }
    assert (body["user"]["email"], body["user"]["emailVerified"]) == ("ada@example.com", False)
    assert body["user"]["image"] is None
    [cookie] = session_cookies(response)
    assert cookie.startswith(f"{SESSION_COOKIE}={body['token']}.")
    assert cookie.endswith("; Max-Age=604800; Path=/; HttpOnly; Secure; SameSite=Lax")

    assert (await client.get("/me")).json() == "ada@example.com"
    assert (await client.get("/maybe")).json() == "ada@example.com"
    current = (await client.get("/api/auth/get-session")).json()
    assert current["user"] == body["user"]
    assert current["session"]["ipAddress"] == "192.0.2.1"
    assert current["session"]["userAgent"] == "Test"

    account = await adapter.find_one("account", [Where("user_id", body["user"]["id"])])
    assert account
    assert (account["provider_id"], account["account_id"]) == ("credential", body["user"]["id"])
    assert await ScryptHasher().verify("password123", str(account["password"]))


async def test_sign_up_without_being_remembered(client: AsyncClient) -> None:
    response = await client.post(
        SIGN_UP, json=ADA | {"rememberMe": False, "image": "https://example.com/a.png"}
    )

    assert response.json()["user"]["image"] == "https://example.com/a.png"
    cookies = session_cookies(response)
    assert [cookie.partition("=")[0] for cookie in cookies] == [SESSION_COOKIE, REMEMBER_COOKIE]
    assert not any("Max-Age" in cookie for cookie in cookies)


async def test_clients_cannot_set_other_fields(client: AsyncClient) -> None:
    response = await client.post(SIGN_UP, json=ADA | {"emailVerified": True, "id": "chosen"})

    user = response.json()["user"]
    assert user["emailVerified"] is False
    assert user["id"] != "chosen"


@pytest.mark.parametrize(
    ("changes", "code", "message"),
    [
        ({"password": "1234567"}, "PASSWORD_TOO_SHORT", "Password too short"),
        ({"password": "x" * 129}, "PASSWORD_TOO_LONG", "Password too long"),
        ({"password": "🔑🔑🔑"}, "PASSWORD_TOO_SHORT", "Password too short"),
        ({"password": ""}, "VALIDATION_ERROR", None),
        ({"email": "bad"}, "VALIDATION_ERROR", "[body.email] Invalid email address"),
        ({"name": None}, "VALIDATION_ERROR", None),
        ({"image": None}, "VALIDATION_ERROR", None),
        ({"rememberMe": "no"}, "VALIDATION_ERROR", None),
    ],
    ids=lambda value: str(value)[:20],
)
async def test_invalid_sign_up(
    adapter: Adapter, client: AsyncClient, changes: dict[str, Any], code: str, message: str | None
) -> None:
    response = await client.post(SIGN_UP, json=ADA | changes)

    body = response.json()
    assert (response.status_code, body["code"]) == (400, code)
    assert message in (None, body["message"])
    assert "set-cookie" not in response.headers
    assert await counts(adapter) == [0, 0, 0]


@pytest.mark.parametrize("password", ["12345678", "x" * 128, "🔑🔑🔑🔑"], ids=len)
async def test_password_length_limits_are_inclusive(client: AsyncClient, password: str) -> None:
    assert (await client.post(SIGN_UP, json=ADA | {"password": password})).status_code == 200


# Each result was checked against better-auth 1.7.32.
@pytest.mark.parametrize("email", ["a+b@x.co", "o'k@x.co", "A_b-c@sub.x.co"])
async def test_valid_emails(client: AsyncClient, email: str) -> None:
    assert (await client.post(SIGN_UP, json=ADA | {"email": email})).status_code == 200


@pytest.mark.parametrize(
    "email",
    ["a@localhost", "a b@x.co", "é@x.co", ".a@x.co", "a..b@x.co", "a.@x.co", "a@-x.co", "a@x.co\n"],
)
async def test_invalid_emails(client: AsyncClient, email: str) -> None:
    assert (await client.post(SIGN_UP, json=ADA | {"email": email})).status_code == 400


async def test_an_email_can_only_sign_up_once(adapter: Adapter, client: AsyncClient) -> None:
    await client.post(SIGN_UP, json=ADA)
    client.cookies.clear()

    response = await client.post(SIGN_UP, json=ADA | {"email": "ADA@example.com"})

    assert response.status_code == 422
    assert response.json() == {
        "code": "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL",
        "message": "User already exists. Use another email.",
    }
    assert "set-cookie" not in response.headers
    assert await counts(adapter) == [1, 1, 1]


async def test_simultaneous_sign_ups_create_one_user(adapter: Adapter, app: FastAPI) -> None:
    async with make_client(app) as first, make_client(app) as second, make_client(app) as third:
        responses = await asyncio.gather(
            *(client.post(SIGN_UP, json=ADA) for client in (first, second, third))
        )

    assert sorted(response.status_code for response in responses) == [200, 422, 422]
    codes = {response.json().get("code") for response in responses}
    assert codes == {None, "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL"}
    assert await counts(adapter) == [1, 1, 1]


async def test_a_failed_sign_up_saves_nothing(
    adapter: Adapter, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("the session cannot be saved")

    monkeypatch.setattr("authwright.email_password.create_session", fail)

    response = await client.post(SIGN_UP, json=ADA)

    assert (response.status_code, response.content) == (500, b"")
    assert "set-cookie" not in response.headers
    assert await counts(adapter) == [0, 0, 0]


@pytest.mark.parametrize("options", [None, EmailPassword(allow_sign_up=False)])
async def test_sign_up_can_be_off(adapter: Adapter, options: EmailPassword | None) -> None:
    async with make_client(make_app(adapter, options)) as client:
        response = await client.post(SIGN_UP, json=ADA)

    assert (response.status_code, response.json()["code"]) == (
        400,
        "EMAIL_PASSWORD_SIGN_UP_DISABLED",
    )


@pytest.fixture
async def ada(client: AsyncClient) -> dict[str, Any]:
    """A user who has signed up and is signed out again."""
    user: dict[str, Any] = (await client.post(SIGN_UP, json=ADA)).json()["user"]
    client.cookies.clear()
    return user


async def test_sign_in(adapter: Adapter, client: AsyncClient, ada: dict[str, Any]) -> None:
    response = await client.post(SIGN_IN, json=CREDENTIALS | {"email": "ADA@example.com"})

    assert response.status_code == 200
    body = response.json()
    assert body == {"redirect": False, "token": body["token"], "user": ada}
    [cookie] = session_cookies(response)
    assert cookie.startswith(f"{SESSION_COOKIE}={body['token']}.")
    assert "; Max-Age=604800; " in cookie
    assert "location" not in response.headers
    assert (await client.get("/me")).json() == "ada@example.com"
    assert await counts(adapter) == [1, 1, 2]  # Signing in does not end other sessions.


async def test_sign_in_without_being_remembered(client: AsyncClient, ada: object) -> None:
    response = await client.post(SIGN_IN, json=CREDENTIALS | {"rememberMe": False})

    cookies = session_cookies(response)
    assert [cookie.partition("=")[0] for cookie in cookies] == [SESSION_COOKIE, REMEMBER_COOKIE]
    assert not any("Max-Age" in cookie for cookie in cookies)


@pytest.mark.parametrize("reason", ["password", "email", "account", "hash", "other account"])
async def test_every_failed_sign_in_looks_the_same(
    adapter: Adapter,
    client: AsyncClient,
    ada: dict[str, Any],
    reason: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = dict(CREDENTIALS)
    where = [Where("user_id", ada["id"])]
    if reason == "password":
        body["password"] = "wrong"
    elif reason == "email":
        body["email"] = "grace@example.com"
    elif reason == "account":
        await adapter.delete_many("account", where)
    elif reason == "hash":
        await adapter.update_many("account", where, {"password": None})
    else:
        await adapter.update_many("account", where, {"provider_id": "github"})
    hashed: list[str] = []
    scrypt = hashlib.scrypt

    def record(*args: Any, **kwargs: Any) -> bytes:
        hashed.append("password")
        return scrypt(*args, **kwargs)

    monkeypatch.setattr("hashlib.scrypt", record)

    response = await client.post(SIGN_IN, json=body)

    assert (response.status_code, response.json()) == (401, INVALID)
    assert "set-cookie" not in response.headers
    assert len(hashed) == 1  # The same work, so the time does not give the reason away.
    assert await adapter.count("session") == 1


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"email": "bad"}, "INVALID_EMAIL"),
        ({"email": None}, "VALIDATION_ERROR"),
        ({"password": "x" * 129}, "PASSWORD_TOO_LONG"),
        ({"password": 5}, "VALIDATION_ERROR"),
        ({"rememberMe": None}, "VALIDATION_ERROR"),
        ({"callbackURL": 5}, "VALIDATION_ERROR"),
    ],
    ids=lambda value: str(value)[:20],
)
async def test_invalid_sign_in(client: AsyncClient, changes: dict[str, Any], code: str) -> None:
    response = await client.post(SIGN_IN, json=CREDENTIALS | changes)

    assert (response.status_code, response.json()["code"]) == (400, code)


async def test_sign_in_can_be_off(adapter: Adapter) -> None:
    async with make_client(make_app(adapter, None)) as client:
        response = await client.post(SIGN_IN, json=CREDENTIALS)

    assert (response.status_code, response.json()["code"]) == (400, "EMAIL_PASSWORD_DISABLED")


async def test_users_can_sign_in_when_sign_up_is_off(adapter: Adapter, ada: object) -> None:
    app = make_app(adapter, EmailPassword(allow_sign_up=False))
    async with make_client(app) as client:
        assert (await client.post(SIGN_IN, json=CREDENTIALS)).status_code == 200


@pytest.mark.parametrize(
    ("url", "location"),
    [("/dashboard?tab=1#top", "/dashboard?tab=1#top"), ("/trang-chủ", "/trang-ch%E1%BB%A7")],
)
async def test_sign_in_with_a_callback_url(
    client: AsyncClient, ada: object, url: str, location: str
) -> None:
    response = await client.post(SIGN_IN, json=CREDENTIALS | {"callbackURL": url})

    assert response.status_code == 200
    assert (response.json()["redirect"], response.json()["url"]) == (True, url)
    assert response.headers["location"] == location


async def test_sign_in_rejects_a_callback_url_on_another_site(
    client: AsyncClient, ada: object
) -> None:
    response = await client.post(SIGN_IN, json=CREDENTIALS | {"callbackURL": "//evil.example"})

    assert response.status_code == 403
    assert response.json() == {"code": "INVALID_CALLBACK_URL", "message": "Invalid callbackURL"}
    assert "set-cookie" not in response.headers


async def test_sign_out(adapter: Adapter, client: AsyncClient) -> None:
    await client.post(SIGN_UP, json=ADA)
    cookies = dict(client.cookies)

    response = await client.post(SIGN_OUT)

    assert (response.status_code, response.json()) == (200, {"success": True})
    assert response.headers.get_list("set-cookie") == CLEARED
    assert await counts(adapter) == [1, 1, 0]
    # A copy of the cookie does not work any more either.
    client.cookies.update(cookies)
    assert (await client.get("/me")).status_code == 401


async def test_sign_out_ends_only_the_current_session(
    adapter: Adapter, client: AsyncClient, ada: object
) -> None:
    await client.post(SIGN_IN, json=CREDENTIALS)
    await client.post(SIGN_OUT, json={})

    assert await adapter.count("session") == 1


async def test_sign_out_when_signed_out(client: AsyncClient) -> None:
    response = await client.post(SIGN_OUT)

    assert (response.status_code, response.json()) == (200, {"success": True})


async def test_sign_out_clears_the_cookie_when_the_database_fails(
    adapter: Adapter,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await client.post(SIGN_UP, json=ADA)

    async def delete(*args: object) -> None:
        raise RuntimeError("the database is down")

    monkeypatch.setattr(adapter, "delete", delete)

    response = await client.post(SIGN_OUT)

    assert response.status_code == 200
    assert response.headers.get_list("set-cookie") == CLEARED
    assert "Could not delete the session" in caplog.messages


async def test_custom_hasher_and_length(adapter: Adapter) -> None:
    class Plain:
        async def hash(self, password: str) -> str:
            return f"plain:{password}"

        async def verify(self, password: str, stored_hash: str) -> bool:
            return stored_hash == f"plain:{password}"

    options = EmailPassword(min_password_length=1, hasher=Plain())
    async with make_client(make_app(adapter, options)) as client:
        await client.post(SIGN_UP, json=ADA | {"password": "x"})
        assert (await client.post(SIGN_IN, json=CREDENTIALS)).status_code == 401
        response = await client.post(SIGN_IN, json=CREDENTIALS | {"password": "x"})
        assert response.status_code == 200

    [account] = await adapter.find_many("account")
    assert account["password"] == "plain:x"


@pytest.mark.parametrize("limits", [(0, 128), (9, 8)])
def test_invalid_password_lengths_are_rejected(limits: tuple[int, int]) -> None:
    with pytest.raises(ValueError):
        EmailPassword(min_password_length=limits[0], max_password_length=limits[1])


async def test_the_router_works_under_a_prefix(adapter: Adapter, app: FastAPI) -> None:
    parent = FastAPI()
    parent.mount("/v1", app)

    async with make_client(parent) as client:
        assert (await client.post(f"/v1{SIGN_UP}", json=ADA)).status_code == 200
        assert (await client.get("/v1/me")).json() == "ada@example.com"
        assert (await client.get("/v1/api/auth/get-session?disableRefresh=true")).json()


async def test_split_cookie_headers_are_joined(client: AsyncClient) -> None:
    await client.post(SIGN_UP, json=ADA)
    session = f"{SESSION_COOKIE}={client.cookies[SESSION_COOKIE]}"
    client.cookies.clear()

    response = await client.get("/me", headers=[("cookie", "theme=dark"), ("cookie", session)])

    assert response.status_code == 200


async def test_routes_are_documented(client: AsyncClient) -> None:
    paths = (await client.get("/openapi.json")).json()["paths"]

    assert len([path for path in paths if path.startswith("/api/auth/")]) == 24
    content = paths[SIGN_UP]["post"]["requestBody"]["content"]
    schema = content["application/json"]["schema"]
    assert set(schema["properties"]) == {
        "name",
        "email",
        "password",
        "image",
        "rememberMe",
        "callbackURL",
    }
    assert schema["required"] == ["name", "email", "password"]
