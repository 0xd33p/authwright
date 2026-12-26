import asyncio
import json
import logging
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import pytest
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient

from authwright import (
    ApiKeys,
    ApiKeyUser,
    Auth,
    DeleteUser,
    EmailPassword,
    RateLimitOptions,
    RateLimitRule,
    SessionOptions,
    User,
)
from authwright.adapter import Adapter, Where
from authwright.api_keys import hash_key
from authwright.fastapi import FastAPIAuth
from authwright.http import APIError, AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
PASSWORD = "password123"
DAY = 86400


class App:
    def __init__(
        self,
        adapter: Adapter | None = None,
        *,
        fresh_age: timedelta = timedelta(days=1),
        **options: Any,
    ) -> None:
        self.adapter = adapter or MemoryAdapter()
        options.setdefault("rate_limit", None)
        self.auth = Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=self.adapter,
            email_password=EmailPassword(),
            delete_user=DeleteUser(),
            session=SessionOptions(fresh_age=fresh_age),
            api_keys=ApiKeys(**options),
            rate_limit=RateLimitOptions(enabled=False),
        )
        self.cookies: dict[str, str] = {}

    async def request(
        self,
        method: str,
        path: str,
        body: object = None,
        *,
        query: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> AuthResponse:
        jar = self.cookies if cookies is None else cookies
        sent = {"origin": ORIGIN} if method == "POST" else {}
        if jar:
            sent["cookie"] = "; ".join(f"{name}={value}" for name, value in jar.items())
        if body is not None:
            sent["content-type"] = "application/json"
        response = await self.auth.handle(
            AuthRequest(
                method,
                f"/api/auth{path}",
                headers=sent | (headers or {}),
                query=query or {},
                body=b"" if body is None else json.dumps(body).encode(),
            )
        )
        for name, value in response.headers:
            if name == "set-cookie":
                key, _, content = value.partition(";")[0].partition("=")
                jar[key] = content
        return response

    async def sign_up(self, email: str = "ada@example.com") -> str:
        self.cookies = {}
        body = {"name": "Ada", "email": email, "password": PASSWORD}
        response = await self.request("POST", "/sign-up/email", body)
        assert response.status == 200, response.body
        return json.loads(response.body)["user"]["id"]

    async def create(self, **body: Any) -> dict[str, Any]:
        response = await self.request("POST", "/api-key/create", body)
        assert response.status == 200, response.body
        return json.loads(response.body)

    async def keys(self, **query: str) -> dict[str, Any]:
        response = await self.request("GET", "/api-key/list", query=query)
        assert response.status == 200, response.body
        return json.loads(response.body)

    async def owner(self, key: str, header: str = "authorization") -> ApiKeyUser | None:
        value = f"Bearer {key}" if header == "authorization" else key
        return await self.auth.get_api_key_user(
            AuthRequest("GET", "/anything", headers={header: value})
        )

    async def row(self, key_id: str) -> dict[str, object]:
        record = await self.adapter.find_one("api_key", [Where("id", key_id)])
        assert record is not None
        return record

    async def change(self, key_id: str, **data: object) -> None:
        await self.adapter.update("api_key", [Where("id", key_id)], data)

    async def age_session(self, age: timedelta) -> None:
        await self.adapter.update_many("session", [], {"created_at": datetime.now(UTC) - age})


def error(response: AuthResponse) -> tuple[int, str]:
    return response.status, json.loads(response.body)["code"]


async def test_create_returns_the_key_once_and_stores_a_hash(adapter: Adapter) -> None:
    app = App(adapter, default_prefix="app_")
    user_id = await app.sign_up()
    response = await app.request("POST", "/api-key/create", {"name": "CI", "expiresIn": 2 * DAY})
    created = json.loads(response.body)
    key = created["key"]

    assert ("cache-control", "no-store") in response.headers
    assert key.startswith("app_") and len(key) == 68 and key[4:].isalpha()
    assert (created["name"], created["prefix"], created["start"]) == ("CI", "app_", key[:6])
    assert (created["referenceId"], created["enabled"], created["configId"]) == (
        user_id,
        True,
        "default",
    )
    assert created["lastRequest"] is None and created["createdAt"].endswith("Z")
    assert created["expiresAt"] is not None
    assert created["metadata"] is None and created["remaining"] is None

    row = await app.row(created["id"])
    assert row["key"] == hash_key(key) != key
    assert key not in [str(value) for value in row.values()]

    listed = await app.request("GET", "/api-key/list")
    one = await app.request("GET", "/api-key/get", query={"id": created["id"]})
    for answer in (listed, one):
        assert answer.status == 200
        assert key.encode() not in answer.body and hash_key(key).encode() not in answer.body
        assert b'"key"' not in answer.body


def test_the_hash_is_the_one_better_auth_stores() -> None:
    # SHA-256 in base64url without padding.
    assert hash_key("abc") == "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"


async def test_keys_are_different() -> None:
    app = App()
    await app.sign_up()
    keys = {(await app.create())["key"] for _ in range(5)}
    assert len(keys) == 5 and all(len(key) == 64 and key.isalpha() for key in keys)


async def test_the_client_can_choose_a_prefix() -> None:
    app = App(default_prefix="app_")
    await app.sign_up()
    assert (await app.create(prefix="live_"))["key"].startswith("live_")


@pytest.mark.parametrize("header", ["authorization", "x-api-key"])
async def test_a_key_names_its_owner(adapter: Adapter, header: str) -> None:
    app = App(adapter)
    user_id = await app.sign_up()
    created = await app.create()

    found = await app.owner(created["key"], header)

    assert found is not None
    assert (found.user.id, found.api_key.id) == (user_id, created["id"])
    assert found.api_key.last_request is not None
    assert (await app.keys())["apiKeys"][0]["lastRequest"] is not None


@pytest.mark.parametrize("key", ["", "wrong", "a" * 64, "a" * 10_000])
async def test_wrong_keys(key: str) -> None:
    app = App()
    await app.sign_up()
    await app.create()
    assert await app.owner(key) is None
    assert await app.auth.verify_api_key(key) is None


async def test_the_stored_hash_is_not_a_key() -> None:
    app = App()
    await app.sign_up()
    created = await app.create()
    assert await app.owner(str((await app.row(created["id"]))["key"])) is None


async def test_a_deleted_key_stops_working(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_up()
    created, other = await app.create(), await app.create()

    response = await app.request("POST", "/api-key/delete", {"keyId": created["id"]})

    assert json.loads(response.body) == {"success": True}
    assert await app.owner(created["key"]) is None
    assert await app.owner(other["key"]) is not None
    assert (await app.keys())["total"] == 1


async def test_a_disabled_key_stops_working() -> None:
    app = App()
    await app.sign_up()
    created = await app.create()
    body = {"keyId": created["id"], "enabled": False}
    assert (await app.request("POST", "/api-key/update", body)).status == 200
    assert await app.owner(created["key"]) is None

    body["enabled"] = True
    assert (await app.request("POST", "/api-key/update", body)).status == 200
    assert await app.owner(created["key"]) is not None


async def test_an_expired_key_stops_working(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_up()
    created = await app.create(expiresIn=DAY)
    assert await app.owner(created["key"]) is not None

    await app.change(created["id"], expires_at=datetime.now(UTC) - timedelta(seconds=1))
    assert await app.owner(created["key"]) is None


async def test_expiry_from_the_options() -> None:
    app = App(default_expires_in=timedelta(days=30))
    await app.sign_up()
    created = await app.create()
    expires_at = datetime.fromisoformat(created["expiresAt"])
    assert timedelta(days=29) < expires_at - datetime.now(UTC) <= timedelta(days=30)

    body = {"keyId": created["id"], "expiresIn": None}
    updated = json.loads((await app.request("POST", "/api-key/update", body)).body)
    assert updated["expiresAt"] is None


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"expiresIn": DAY - 1}, "EXPIRES_IN_IS_TOO_SMALL"),
        ({"expiresIn": 365 * DAY + 1}, "EXPIRES_IN_IS_TOO_LARGE"),
        ({"name": ""}, "INVALID_NAME_LENGTH"),
        ({"name": "a" * 33}, "INVALID_NAME_LENGTH"),
        ({"prefix": "a b"}, "VALIDATION_ERROR"),
        ({"prefix": "a" * 33}, "VALIDATION_ERROR"),
        ({"configId": "other"}, "NO_DEFAULT_API_KEY_CONFIGURATION_FOUND"),
        ({"rateLimitMax": 1000}, "SERVER_ONLY_PROPERTY"),
        ({"rateLimitEnabled": False}, "SERVER_ONLY_PROPERTY"),
        ({"remaining": 5}, "SERVER_ONLY_PROPERTY"),
        ({"permissions": {"a": ["b"]}}, "SERVER_ONLY_PROPERTY"),
        ({"metadata": {"a": 1}}, "METADATA_DISABLED"),
        ({"organizationId": "o"}, "ORGANIZATION_PLUGIN_REQUIRED"),
    ],
)
async def test_what_create_refuses(body: dict[str, Any], code: str) -> None:
    app = App()
    await app.sign_up()
    assert error(await app.request("POST", "/api-key/create", body)) == (400, code)
    assert await app.adapter.count("api_key") == 0


async def test_a_client_cannot_create_for_another_user() -> None:
    app = App()
    other = await app.sign_up("other@example.com")
    await app.sign_up()
    response = await app.request("POST", "/api-key/create", {"userId": other})
    assert error(response) == (401, "UNAUTHORIZED_SESSION")


async def test_a_name_can_be_required() -> None:
    app = App(require_name=True)
    await app.sign_up()
    assert error(await app.request("POST", "/api-key/create", {})) == (400, "NAME_REQUIRED")


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", "/api-key/create", {}),
        ("GET", "/api-key/list", None),
        ("GET", "/api-key/get", None),
        ("POST", "/api-key/update", {"keyId": "x", "name": "y"}),
        ("POST", "/api-key/delete", {"keyId": "x"}),
    ],
)
async def test_every_route_needs_a_session(method: str, path: str, body: object) -> None:
    app = App()
    assert (await app.request(method, path, body)).status == 401


async def test_creating_needs_a_fresh_session() -> None:
    app = App()
    await app.sign_up()
    created = await app.create()
    await app.age_session(timedelta(days=1, seconds=1))

    response = await app.request("POST", "/api-key/create", {})
    assert error(response) == (403, "SESSION_NOT_FRESH")
    for change in ({"enabled": True}, {"expiresIn": None}, {"expiresIn": DAY}):
        body = {"keyId": created["id"]} | change
        response = await app.request("POST", "/api-key/update", body)
        assert error(response) == (403, "SESSION_NOT_FRESH")
    # Looking, renaming and turning off do not give anyone more access.
    assert (await app.keys())["total"] == 1
    for change in ({"name": "new"}, {"enabled": False}):
        body = {"keyId": created["id"]} | change
        assert (await app.request("POST", "/api-key/update", body)).status == 200
    response = await app.request("POST", "/api-key/delete", {"keyId": created["id"]})
    assert response.status == 200


async def test_freshness_can_be_turned_off() -> None:
    app = App(fresh_age=timedelta(0))
    await app.sign_up()
    await app.age_session(timedelta(days=5))
    await app.create()


async def test_users_only_reach_their_own_keys(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_up("victim@example.com")
    created = await app.create(name="victim")
    await app.sign_up("attacker@example.com")
    missing = (404, "KEY_NOT_FOUND")

    assert (await app.keys())["apiKeys"] == []
    assert (await app.keys())["total"] == 0
    response = await app.request("GET", "/api-key/get", query={"id": created["id"]})
    assert error(response) == missing
    body: dict[str, object] = {"keyId": created["id"], "name": "mine"}
    assert error(await app.request("POST", "/api-key/update", body)) == missing
    response = await app.request("POST", "/api-key/delete", {"keyId": created["id"]})
    assert error(response) == missing

    assert (await app.row(created["id"]))["name"] == "victim"
    assert await app.owner(created["key"]) is not None


@pytest.mark.parametrize("header", ["authorization", "x-api-key"])
async def test_a_key_cannot_manage_the_account_or_keys(header: str) -> None:
    app = App()
    await app.sign_up()
    created = await app.create()
    key = created["key"]
    headers = {header: f"Bearer {key}" if header == "authorization" else key}

    for method, path, body in (
        ("POST", "/api-key/create", {}),
        ("GET", "/api-key/list", None),
        ("POST", "/api-key/delete", {"keyId": created["id"]}),
        ("POST", "/delete-user", {}),
        ("POST", "/change-password", {"currentPassword": PASSWORD, "newPassword": "new-one-1234"}),
        ("POST", "/update-user", {"name": "x"}),
        ("GET", "/list-sessions", None),
    ):
        response = await app.request(method, path, body, headers=headers, cookies={})
        assert response.status == 401, path
    response = await app.request("GET", "/get-session", headers=headers, cookies={})
    assert response.body == b"null"
    assert await app.adapter.count("api_key") == 1


async def test_listing(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_up()
    for name in ("b", "c", "a"):
        await app.create(name=name)

    def names(page: dict[str, Any]) -> list[str]:
        return [item["name"] for item in page["apiKeys"]]

    assert names(await app.keys()) == ["b", "c", "a"]
    page = await app.keys(sortBy="name", sortDirection="desc", limit="2", offset="1")
    assert names(page) == ["b", "a"]
    assert (page["total"], page["limit"], page["offset"]) == (3, 2, 1)


@pytest.mark.parametrize(
    "query", [{"limit": "-1"}, {"limit": "x"}, {"offset": "9" * 20}, {"sortBy": "key"}]
)
async def test_bad_list_queries(query: dict[str, str]) -> None:
    app = App()
    await app.sign_up()
    response = await app.request("GET", "/api-key/list", query=query)
    assert error(response) == (400, "VALIDATION_ERROR")


async def test_update_needs_something_to_change() -> None:
    app = App()
    await app.sign_up()
    created = await app.create()
    response = await app.request("POST", "/api-key/update", {"keyId": created["id"]})
    assert error(response) == (400, "NO_VALUES_TO_UPDATE")


async def test_the_default_limit_is_that_of_better_auth() -> None:
    assert ApiKeys().rate_limit == RateLimitRule(window=timedelta(days=1), max=10)


async def test_each_key_has_its_own_limit(adapter: Adapter) -> None:
    app = App(adapter, rate_limit=RateLimitRule(window=timedelta(seconds=60), max=2))
    await app.sign_up()
    first, second = await app.create(), await app.create()
    assert (first["rateLimitMax"], first["rateLimitTimeWindow"]) == (2, 60_000)

    for _ in range(2):
        assert await app.owner(first["key"]) is not None
    with pytest.raises(APIError) as refused:
        await app.owner(first["key"])

    assert (refused.value.status, refused.value.code) == (429, "RATE_LIMITED")
    assert refused.value.retry_after is not None and 55 <= refused.value.retry_after <= 60
    assert first["key"] not in str(refused.value.message)
    assert await app.owner(second["key"]) is not None

    # A window without requests starts the count over.
    past = datetime.now(UTC) - timedelta(seconds=61)
    await app.change(first["id"], last_request=past)
    assert await app.owner(first["key"]) is not None
    assert (await app.row(first["id"]))["request_count"] == 1


async def test_simultaneous_requests_cannot_pass_the_limit(adapter: Adapter) -> None:
    app = App(adapter, rate_limit=RateLimitRule(window=timedelta(seconds=60), max=3))
    await app.sign_up()
    key = (await app.create())["key"]

    async def use() -> bool:
        try:
            return await app.owner(key) is not None
        except APIError:
            return False

    assert sum(await asyncio.gather(*(use() for _ in range(10)))) == 3


async def test_the_server_can_change_the_limit_of_one_key() -> None:
    app = App(rate_limit=RateLimitRule(window=timedelta(seconds=60), max=1))
    await app.sign_up()
    created = await app.create()
    await app.owner(created["key"])

    rule = RateLimitRule(window=timedelta(seconds=60), max=2)
    assert await app.auth.set_api_key_rate_limit(created["id"], rule)
    for _ in range(2):
        assert await app.owner(created["key"]) is not None
    with pytest.raises(APIError):
        await app.owner(created["key"])

    assert await app.auth.set_api_key_rate_limit(created["id"], None)
    for _ in range(5):
        assert await app.owner(created["key"]) is not None
    assert not await app.auth.set_api_key_rate_limit("missing", None)


async def test_deleting_the_user_removes_the_keys(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_up("other@example.com")
    other = await app.create()
    await app.sign_up()
    created = await app.create()

    assert (await app.request("POST", "/delete-user", {})).status == 200

    assert await app.owner(created["key"]) is None
    assert await app.owner(other["key"]) is not None
    assert await app.adapter.count("api_key") == 1


async def test_a_key_without_its_user_is_refused() -> None:
    app = App()
    user_id = await app.sign_up()
    key = (await app.create())["key"]
    await app.adapter.delete_many("user", [Where("id", user_id)])
    assert await app.owner(key) is None


async def test_keys_stay_out_of_logs(caplog: pytest.LogCaptureFixture) -> None:
    app = App(rate_limit=RateLimitRule(window=timedelta(seconds=60), max=1))
    await app.sign_up()
    with caplog.at_level(logging.DEBUG):
        response = await app.request("POST", "/api-key/create", {})
        key = json.loads(response.body)["key"]
        found = await app.owner(key)
        with pytest.raises(APIError) as refused:
            await app.owner(key)
    request = AuthRequest("GET", "/", headers={"authorization": f"Bearer {key}"})

    for text in (caplog.text, repr(response), repr(found), repr(request), str(refused.value)):
        assert key not in text and hash_key(key) not in text


async def test_no_routes_without_api_keys() -> None:
    auth = Auth(secret=SECRET, base_url=ORIGIN, adapter=MemoryAdapter())
    response = await auth.handle(AuthRequest("GET", "/api/auth/api-key/list"))
    assert response.status == 404
    with pytest.raises(RuntimeError):
        await auth.verify_api_key("x")


@pytest.mark.parametrize(
    "options", [{"default_prefix": "a b"}, {"default_expires_in": timedelta(0)}]
)
def test_invalid_options(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        ApiKeys(**options)


@pytest.fixture
async def client() -> AsyncGenerator[tuple[AsyncClient, str]]:
    app_ = App(rate_limit=RateLimitRule(window=timedelta(seconds=60), max=2))
    await app_.sign_up()
    key = (await app_.create())["key"]
    integration = FastAPIAuth(app_.auth)
    web = FastAPI()
    web.include_router(integration.router)

    @web.get("/v1/me")
    async def me(current: Annotated[ApiKeyUser, Depends(integration.require_api_key)]) -> User:
        return current.user

    async with AsyncClient(transport=ASGITransport(web), base_url=ORIGIN) as http:
        yield http, key


async def test_the_fastapi_dependency(client: tuple[AsyncClient, str]) -> None:
    http, key = client
    for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": f"Basic {key}"}):
        response = await http.get("/v1/me", headers=headers)
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid API key"}
        assert response.headers["www-authenticate"] == "Bearer"

    headers = {"Authorization": f"Bearer {key}"}
    for _ in range(2):
        response = await http.get("/v1/me", headers=headers)
        assert response.json()["email"] == "ada@example.com"
    response = await http.get("/v1/me", headers=headers)
    assert response.status_code == 429
    assert 55 <= int(response.headers["retry-after"]) <= 60
    assert key not in response.text
