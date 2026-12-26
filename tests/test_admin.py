import json
import logging
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import parse_qsl, urlsplit

import pytest
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from test_sqlalchemy import POSTGRESQL_URL

from authwright import (
    Admin,
    ApiKeys,
    Auth,
    AuthSession,
    ChangeEmail,
    EmailPassword,
    EmailVerification,
    RateLimitOptions,
    VerificationEmail,
)
from authwright.adapter import Adapter, Where
from authwright.fastapi import FastAPIAuth
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter
from authwright.sqlalchemy import (
    AccountMixin,
    AdminUserMixin,
    ApiKeyMixin,
    SessionMixin,
    SQLAlchemyAdapter,
    UserMixin,
    VerificationMixin,
)

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
PASSWORD = "password123"
SESSION = "__Secure-better-auth.session_token"


class Base(DeclarativeBase): ...


class UserTable(AdminUserMixin, Base): ...


class SessionTable(SessionMixin, Base): ...


class AccountTable(AccountMixin, Base): ...


class VerificationTable(VerificationMixin, Base): ...


class ApiKeyTable(ApiKeyMixin, Base): ...


@pytest.fixture(params=["memory", "sqlite", "postgresql"])
async def adapter(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncGenerator[Adapter]:
    if request.param == "memory":
        yield MemoryAdapter()
        return
    url = f"sqlite+aiosqlite:///{tmp_path / 'admin.db'}"
    if request.param == "postgresql":
        if POSTGRESQL_URL is None:
            pytest.skip("AUTHWRIGHT_TEST_POSTGRESQL_URL is not set")
        url = POSTGRESQL_URL
    engine = create_async_engine(url)
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.run_sync(Base.metadata.create_all)
    yield SQLAlchemyAdapter(
        async_sessionmaker(engine),
        user=UserTable,
        session=SessionTable,
        account=AccountTable,
        verification=VerificationTable,
        api_key=ApiKeyTable,
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
    await engine.dispose()


class App:
    def __init__(self, adapter: Adapter | None = None, **options: Any) -> None:
        self.adapter = adapter or MemoryAdapter()
        options.setdefault("admin", Admin())

        async def send(_: object) -> None:
            pass

        self.auth = Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=self.adapter,
            email_password=EmailPassword(),
            email_verification=EmailVerification(send_verification_email=send),
            change_email=ChangeEmail(),
            api_keys=ApiKeys(),
            rate_limit=RateLimitOptions(enabled=False),
            **options,
        )

    async def request(
        self, method: str, path: str, body: object = None, *, cookie: str = ""
    ) -> AuthResponse:
        headers = {"origin": ORIGIN} if method == "POST" else {}
        if cookie:
            headers["cookie"] = cookie
        if body is not None:
            headers["content-type"] = "application/json"
        raw = b"" if body is None else json.dumps(body).encode()
        return await self.auth.handle(
            AuthRequest(method, f"/api/auth{path}", headers=headers, body=raw)
        )

    async def sign_up(self, name: str) -> tuple[str, str]:
        """Return the ID and the session cookie."""
        body = {"name": name, "email": f"{name}@example.com", "password": PASSWORD}
        response = await self.request("POST", "/sign-up/email", body)
        assert response.status == 200, response.body
        return json.loads(response.body)["user"]["id"], cookie_of(response)

    async def sign_in(self, name: str) -> AuthResponse:
        body = {"email": f"{name}@example.com", "password": PASSWORD}
        return await self.request("POST", "/sign-in/email", body)

    async def session(self, cookie: str) -> AuthSession | None:
        return await self.auth.get_session(AuthRequest("GET", "/", headers={"cookie": cookie}))

    async def admin(self) -> tuple[str, str]:
        user_id, cookie = await self.sign_up("root")
        assert await self.auth.set_role(user_id, "admin")
        return user_id, cookie

    async def api_key(self, cookie: str) -> str:
        response = await self.request("POST", "/api-key/create", {}, cookie=cookie)
        assert response.status == 200, response.body
        return json.loads(response.body)["key"]

    async def row(self, user_id: str) -> dict[str, object]:
        record = await self.adapter.find_one("user", [Where("id", user_id)])
        assert record is not None
        return record

    async def age_sessions(self) -> None:
        past = datetime.now(UTC) - timedelta(days=2)
        await self.adapter.update_many("session", [], {"created_at": past})


def cookie_of(response: AuthResponse) -> str:
    return next(
        value.partition(";")[0]
        for name, value in response.headers
        if name == "set-cookie" and value.startswith(SESSION)
    )


def code(response: AuthResponse) -> tuple[int, str]:
    return response.status, json.loads(response.body)["code"]


async def test_a_new_user_has_the_default_role(adapter: Adapter) -> None:
    app = App(adapter)
    _, cookie = await app.sign_up("ada")
    user = json.loads((await app.request("GET", "/get-session", cookie=cookie)).body)["user"]

    assert (user["role"], user["banned"]) == ("user", False)
    assert user["banReason"] is None and user["banExpires"] is None


async def test_without_the_option_users_have_no_admin_fields() -> None:
    app = App(admin=None)
    response = await app.request(
        "POST",
        "/sign-up/email",
        {"name": "Ada", "email": "ada@example.com", "password": PASSWORD},
    )
    user = json.loads(response.body)["user"]
    assert not {"role", "banned", "banReason", "banExpires"} & set(user)
    assert not {"role", "banned"} & set((await app.adapter.find_many("user", []))[0])
    for path in ("/admin/ban-user", "/admin/unban-user", "/admin/set-role"):
        assert (await app.request("POST", path, {})).status == 404
    with pytest.raises(RuntimeError):
        await app.auth.ban_user("x")


async def test_a_ban_closes_every_door(adapter: Adapter) -> None:
    app = App(adapter)
    user_id, cookie = await app.sign_up("ada")
    second = cookie_of(await app.sign_in("ada"))
    key = await app.api_key(cookie)
    _, other = await app.sign_up("grace")

    assert await app.auth.ban_user(user_id, reason="spam")

    assert await app.session(cookie) is None and await app.session(second) is None
    assert await app.adapter.count("session", [Where("user_id", user_id)]) == 0
    assert await app.auth.verify_api_key(key) is None
    refused = await app.sign_in("ada")
    assert code(refused) == (403, "BANNED_USER")
    assert not [1 for name, _ in refused.headers if name == "set-cookie" and SESSION in _]
    assert (await app.row(user_id))["ban_reason"] == "spam"
    # Nobody else is touched.
    assert await app.session(other) is not None


async def test_a_wrong_password_does_not_reveal_a_ban() -> None:
    app = App()
    user_id, _ = await app.sign_up("ada")
    await app.auth.ban_user(user_id)
    body = {"email": "ada@example.com", "password": "wrong-password"}
    response = await app.request("POST", "/sign-in/email", body)
    assert code(response) == (401, "INVALID_EMAIL_OR_PASSWORD")


async def test_a_session_left_over_is_refused(adapter: Adapter) -> None:
    """One created while the ban was being set must not work."""
    app = App(adapter)
    user_id, cookie = await app.sign_up("ada")
    key = await app.api_key(cookie)
    await app.adapter.update("user", [Where("id", user_id)], {"banned": True})

    assert await app.session(cookie) is None
    assert await app.auth.verify_api_key(key) is None
    assert (await app.request("GET", "/list-sessions", cookie=cookie)).status == 401
    assert (await app.request("GET", "/get-session", cookie=cookie)).body == b"null"


async def test_unbanning(adapter: Adapter) -> None:
    app = App(adapter)
    user_id, cookie = await app.sign_up("ada")
    key = await app.api_key(cookie)
    await app.auth.ban_user(user_id, reason="spam", expires_in=timedelta(days=1))
    # A session that slipped in while the ban was being set.
    session = {"id": "s1", "user_id": user_id, "token": "t", "ip_address": "", "user_agent": ""}
    now = datetime.now(UTC)
    session |= {"created_at": now, "updated_at": now, "expires_at": now + timedelta(days=1)}
    await app.adapter.create("session", session)

    assert await app.auth.unban_user(user_id)

    assert await app.adapter.count("session") == 0
    row = await app.row(user_id)
    assert (row["banned"], row["ban_reason"], row["ban_expires"]) == (False, None, None)
    assert (await app.sign_in("ada")).status == 200
    assert await app.auth.verify_api_key(key) is not None
    assert await app.session(cookie) is None  # Old sessions stay ended.


async def test_a_ban_runs_out(adapter: Adapter) -> None:
    app = App(adapter)
    user_id, cookie = await app.sign_up("ada")
    key = await app.api_key(cookie)
    await app.auth.ban_user(user_id, expires_in=timedelta(days=1))
    assert (await app.sign_in("ada")).status == 403

    past = datetime.now(UTC) - timedelta(seconds=1)
    await app.adapter.update("user", [Where("id", user_id)], {"ban_expires": past})

    assert await app.auth.verify_api_key(key) is not None
    assert (await app.sign_in("ada")).status == 200
    assert (await app.row(user_id))["banned"] is False


async def test_a_ban_ends_a_pending_change_of_address() -> None:
    app = App()
    user_id, cookie = await app.sign_up("ada")
    body = {"newEmail": "new@example.com"}
    assert (await app.request("POST", "/change-email", body, cookie=cookie)).status == 200
    assert await app.adapter.count("verification") == 1
    await app.auth.ban_user(user_id)
    assert await app.adapter.count("verification") == 0


async def test_server_methods_answer_for_a_missing_user() -> None:
    app = App()
    assert not await app.auth.ban_user("missing")
    assert not await app.auth.unban_user("missing")
    assert not await app.auth.set_role("missing", "admin")
    with pytest.raises(ValueError):
        await app.auth.set_role("missing", "owner")
    with pytest.raises(ValueError):
        await app.auth.ban_user("missing", expires_in=timedelta(0))


async def test_an_admin_manages_users_over_http(adapter: Adapter) -> None:
    app = App(adapter)
    _, admin = await app.admin()
    user_id, cookie = await app.sign_up("ada")

    body = {"userId": user_id, "banReason": "spam", "banExpiresIn": 3600}
    response = await app.request("POST", "/admin/ban-user", body, cookie=admin)
    user = json.loads(response.body)["user"]
    assert (user["banned"], user["banReason"]) == (True, "spam")
    assert user["banExpires"].endswith("Z")
    assert await app.session(cookie) is None

    response = await app.request("POST", "/admin/unban-user", {"userId": user_id}, cookie=admin)
    assert json.loads(response.body)["user"]["banned"] is False

    body = {"userId": user_id, "role": ["user", "admin"]}
    response = await app.request("POST", "/admin/set-role", body, cookie=admin)
    assert json.loads(response.body)["user"]["role"] == "user,admin"


ADMIN_REQUESTS: list[tuple[str, dict[str, str], str]] = [
    ("/admin/ban-user", {}, "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS"),
    ("/admin/unban-user", {}, "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS"),
    ("/admin/set-role", {"role": "admin"}, "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE"),
]


@pytest.mark.parametrize(("path", "body", "error"), ADMIN_REQUESTS)
async def test_only_admins_use_the_routes(path: str, body: dict[str, str], error: str) -> None:
    app = App()
    victim, _ = await app.sign_up("victim")
    own_id, cookie = await app.sign_up("eve")
    for target in (victim, own_id):
        request = body | {"userId": target}
        assert code(await app.request("POST", path, request, cookie=cookie)) == (403, error)
        assert (await app.request("POST", path, request)).status == 401
    assert (await app.row(own_id))["role"] == "user"
    assert (await app.row(victim))["banned"] is False


@pytest.mark.parametrize(("path", "body", "error"), ADMIN_REQUESTS[1:])
async def test_giving_access_needs_a_fresh_session(
    path: str, body: dict[str, str], error: str
) -> None:
    app = App()
    _, admin = await app.admin()
    user_id, _ = await app.sign_up("ada")
    await app.age_sessions()

    response = await app.request("POST", path, body | {"userId": user_id}, cookie=admin)

    assert code(response) == (403, "SESSION_NOT_FRESH")
    # Stopping an abuser does not wait for a new sign-in.
    response = await app.request("POST", "/admin/ban-user", {"userId": user_id}, cookie=admin)
    assert response.status == 200


async def test_what_the_routes_refuse() -> None:
    app = App()
    admin_id, admin = await app.admin()
    user_id, _ = await app.sign_up("ada")

    async def post(path: str, body: object) -> AuthResponse:
        return await app.request("POST", path, body, cookie=admin)

    response = await post("/admin/ban-user", {"userId": admin_id})
    assert code(response) == (400, "YOU_CANNOT_BAN_YOURSELF")
    response = await post("/admin/ban-user", {"userId": "missing"})
    assert code(response) == (404, "USER_NOT_FOUND")
    for seconds in (0, -1, 1e-9, 10**18):
        response = await post("/admin/ban-user", {"userId": user_id, "banExpiresIn": seconds})
        assert response.status == 400, seconds
    for role in ("owner", "user,admin", [], ["user", "owner"]):
        response = await post("/admin/set-role", {"userId": user_id, "role": role})
        assert code(response) == (400, "YOU_ARE_NOT_ALLOWED_TO_SET_NON_EXISTENT_VALUE"), role


@pytest.mark.parametrize("field", [{"role": "admin"}, {"banned": False}, {"banExpires": None}])
async def test_users_cannot_set_their_own_role_or_ban(field: dict[str, object]) -> None:
    app = App()
    body = {"name": "Eve", "email": "eve@example.com", "password": PASSWORD} | field
    response = await app.request("POST", "/sign-up/email", body)
    user_id = json.loads(response.body)["user"]["id"]
    cookie = cookie_of(response)
    await app.request("POST", "/update-user", {"name": "New"} | field, cookie=cookie)

    row = await app.row(user_id)
    assert (row["name"], row["role"], row["banned"]) == ("New", "user", False)


async def test_fastapi_requires_a_role() -> None:
    app = App()
    admin_id, admin = await app.admin()
    _, user = await app.sign_up("ada")
    integration = FastAPIAuth(app.auth)
    assert integration.auth is app.auth
    web = FastAPI()

    @web.get("/admin-only")
    async def admin_only(
        current: Annotated[AuthSession, Depends(integration.require_role("admin", "staff"))],
    ) -> str:
        return current.user.id

    async with AsyncClient(transport=ASGITransport(web), base_url=ORIGIN) as http:

        async def get(cookie: str) -> tuple[int, object]:
            response = await http.get("/admin-only", headers={"cookie": cookie})
            return response.status_code, response.json()

        assert await get(admin) == (200, admin_id)
        assert await get(user) == (403, {"detail": "Forbidden"})
        assert (await get(""))[0] == 401
        await app.auth.ban_user(admin_id)
        assert (await get(admin))[0] == 401
    with pytest.raises(ValueError):
        integration.require_role()


async def test_part_of_a_role_is_not_the_role() -> None:
    app = App(admin=Admin(roles=("user", "admin", "admin-viewer")))
    user_id, cookie = await app.sign_up("ada")
    await app.auth.set_role(user_id, "admin-viewer")
    current = await app.session(cookie)
    assert current is not None
    assert not current.user.has_role("admin") and current.user.has_role("admin-viewer")


@pytest.mark.parametrize(
    "options",
    [
        {"roles": ("user", "a,b")},
        {"default_role": "guest"},
        {"admin_roles": ("root",)},
        {"default_role": "admin"},
    ],
)
def test_invalid_options(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        Admin(**options)


async def test_the_ban_reason_stays_out_of_logs(caplog: pytest.LogCaptureFixture) -> None:
    app = App()
    user_id, _ = await app.sign_up("ada")
    with caplog.at_level(logging.DEBUG):
        await app.auth.ban_user(user_id, reason="a-private-reason")
        await app.sign_in("ada")
    assert "a-private-reason" not in caplog.text


async def test_the_application_s_own_columns_are_left_alone(tmp_path: Path) -> None:
    """An application may have had a `role` or `banned` column before roles existed here."""

    class OwnBase(DeclarativeBase): ...

    class OwnUser(UserMixin, OwnBase):
        role: Mapped[int] = mapped_column(default=7)
        banned: Mapped[bool] = mapped_column(default=True)

    class OwnSession(SessionMixin, OwnBase): ...

    class OwnAccount(AccountMixin, OwnBase): ...

    class OwnVerification(VerificationMixin, OwnBase): ...

    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'own.db'}")
    async with engine.begin() as connection:
        await connection.run_sync(OwnBase.metadata.create_all)
    adapter = SQLAlchemyAdapter(
        async_sessionmaker(engine),
        user=OwnUser,
        session=OwnSession,
        account=OwnAccount,
        verification=OwnVerification,
    )
    app = App(adapter, admin=None)
    user_id, cookie = await app.sign_up("ada")
    assert (await app.sign_in("ada")).status == 200
    body = (await app.request("GET", "/get-session", cookie=cookie)).body
    assert not {"role", "banned"} & set(json.loads(body)["user"])
    assert not {"role", "banned"} & set(await app.row(user_id))
    await engine.dispose()


async def test_the_answer_for_a_taken_address_looks_like_a_new_account() -> None:
    app = App()
    app.auth = Auth(
        secret=SECRET,
        base_url=ORIGIN,
        adapter=app.adapter,
        email_password=EmailPassword(require_email_verification=True),
        email_verification=EmailVerification(send_verification_email=_ignore),
        rate_limit=RateLimitOptions(enabled=False),
        admin=Admin(),
    )
    body = {"name": "ada", "email": "ada@example.com", "password": PASSWORD}
    first = json.loads((await app.request("POST", "/sign-up/email", body)).body)["user"]
    second = json.loads((await app.request("POST", "/sign-up/email", body)).body)["user"]

    assert first.keys() == second.keys()
    assert (first["role"], first["banned"]) == (second["role"], second["banned"])


async def test_a_banned_user_is_not_signed_in_by_a_verification_link() -> None:
    links: list[str] = []

    async def send(email: VerificationEmail) -> None:
        links.append(email.url)

    app = App()
    app.auth = Auth(
        secret=SECRET,
        base_url=ORIGIN,
        adapter=app.adapter,
        email_password=EmailPassword(require_email_verification=True),
        email_verification=EmailVerification(
            send_verification_email=send, auto_sign_in_after_verification=True
        ),
        rate_limit=RateLimitOptions(enabled=False),
        admin=Admin(),
    )
    body = {"name": "ada", "email": "ada@example.com", "password": PASSWORD}
    response = await app.request("POST", "/sign-up/email", body)
    await response.run_background()
    user_id = json.loads(response.body)["user"]["id"]
    await app.auth.ban_user(user_id, reason="spam")

    query = dict(parse_qsl(urlsplit(links[0]).query)) | {"callbackURL": "/done"}
    response = await app.auth.handle(AuthRequest("GET", "/api/auth/verify-email", query=query))

    assert (response.status, dict(response.headers)["location"]) == (302, "/done")
    assert await app.adapter.count("session") == 0


async def _ignore(_: object) -> None:
    pass
