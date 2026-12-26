import json
from collections.abc import AsyncGenerator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from test_sqlalchemy import AccountModel, Base, SessionModel, UserModel, VerificationModel

from authwright import Auth, Session, SessionOptions, User
from authwright.adapter import Adapter, Where
from authwright.endpoints import RequestContext
from authwright.http import AuthRequest
from authwright.memory import MemoryAdapter
from authwright.sessions import start_session
from authwright.sqlalchemy import SQLAlchemyAdapter

SECRET = "0123456789abcdef0123456789abcdef"
SESSION_COOKIE = "__Secure-better-auth.session_token"
REMEMBER_COOKIE = "__Secure-better-auth.dont_remember"
ATTRIBUTES = "Path=/; HttpOnly; Secure; SameSite=Lax"
CLEARED = [f"{name}=; Max-Age=0; {ATTRIBUTES}" for name in (SESSION_COOKIE, REMEMBER_COOKIE)]
DAY = timedelta(days=1)


@pytest.fixture(params=["memory", "sqlite"])
async def adapter(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncGenerator[Adapter]:
    if request.param == "memory":
        yield MemoryAdapter()
        return
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    yield SQLAlchemyAdapter(
        async_sessionmaker(engine),
        user=UserModel,
        session=SessionModel,
        account=AccountModel,
        verification=VerificationModel,
    )
    await engine.dispose()


class Browser:
    """Sends requests and keeps cookies."""

    def __init__(self, auth: Auth) -> None:
        self.auth = auth
        self.cookies: dict[str, str] = {}
        self.set_cookies: list[str] = []
        self.headers: dict[str, str] = {}

    def request(
        self, method: str = "GET", path: str = "/", *, query: Mapping[str, str] | None = None
    ) -> AuthRequest:
        cookie = "; ".join(f"{name}={value}" for name, value in self.cookies.items())
        return AuthRequest(
            method,
            f"/api/auth{path}",
            headers={"Cookie": cookie, "User-Agent": "Test", "Content-Type": "application/json"},
            query=query or {},
            client_ip="192.0.2.1",
        )

    async def sign_in(self, user: User, *, remember: bool = True) -> Session:
        ctx = RequestContext(self.auth.context, self.request())
        session = await start_session(ctx, user.id, remember=remember)
        self._store(ctx.response_headers)
        return session

    async def get(self, path: str, **query: str) -> tuple[int, Any]:
        return await self._send(self.request("GET", path, query=query))

    async def post(self, path: str, body: object = None) -> tuple[int, Any]:
        request = self.request("POST", path)
        content = json.dumps({} if body is None else body).encode()
        return await self._send(
            AuthRequest(request.method, request.path, headers=request.headers, body=content)
        )

    async def _send(self, request: AuthRequest) -> tuple[int, Any]:
        response = await self.auth.handle(request)
        self._store(response.headers)
        self.headers = {name: value for name, value in response.headers if name != "set-cookie"}
        return response.status, json.loads(response.body)

    def _store(self, headers: list[tuple[str, str]]) -> None:
        self.set_cookies = [value for name, value in headers if name == "set-cookie"]
        for header in self.set_cookies:
            name, _, value = header.partition(";")[0].partition("=")
            if value:
                self.cookies[name] = value
            else:
                self.cookies.pop(name, None)


def make_auth(adapter: Adapter, session: SessionOptions | None = None) -> Auth:
    return Auth(secret=SECRET, base_url="https://api.example.com", adapter=adapter, session=session)


async def add_user(adapter: Adapter, name: str = "ada") -> User:
    user = User(name=name, email=f"{name}@example.com")
    await adapter.create("user", user.to_record())
    return user


async def change(adapter: Adapter, session: Session, **data: object) -> None:
    assert await adapter.update("session", [Where("id", session.id)], data)


async def stored(adapter: Adapter, session: Session) -> Session | None:
    record = await adapter.find_one("session", [Where("id", session.id)])
    return Session.model_validate(record) if record else None


@pytest.fixture
async def user(adapter: Adapter) -> User:
    return await add_user(adapter)


@pytest.fixture
def browser(adapter: Adapter) -> Browser:
    return Browser(make_auth(adapter))


async def test_get_session_when_signed_out(browser: Browser) -> None:
    assert await browser.get("/get-session") == (200, None)
    assert browser.set_cookies == []
    assert browser.headers == {
        "cache-control": "no-store",
        "pragma": "no-cache",
        "content-type": "application/json",
    }


async def test_sign_in_sets_the_cookie_and_get_session_returns_it(
    browser: Browser, user: User
) -> None:
    session = await browser.sign_in(user)

    assert len(session.token) == 32
    value = browser.cookies[SESSION_COOKIE]
    assert value.startswith(f"{session.token}.")
    assert browser.set_cookies == [f"{SESSION_COOKIE}={value}; Max-Age=604800; {ATTRIBUTES}"]

    status, body = await browser.get("/get-session")
    assert status == 200
    assert body == {
        "session": session.model_dump(mode="json"),
        "user": user.model_dump(mode="json"),
    }
    assert set(body["session"]) == {
        "id",
        "userId",
        "token",
        "expiresAt",
        "createdAt",
        "updatedAt",
        "ipAddress",
        "userAgent",
    }
    assert (body["session"]["ipAddress"], body["session"]["userAgent"]) == ("192.0.2.1", "Test")
    assert browser.set_cookies == []


async def test_http_cookies_are_not_secure(adapter: Adapter, user: User) -> None:
    browser = Browser(Auth(secret=SECRET, base_url="http://localhost:8000", adapter=adapter))
    await browser.sign_in(user)

    [header] = browser.set_cookies
    assert header.startswith("better-auth.session_token=")
    assert header.endswith("; Max-Age=604800; Path=/; HttpOnly; SameSite=Lax")


async def test_a_modified_cookie_is_rejected(
    adapter: Adapter, browser: Browser, user: User
) -> None:
    session = await browser.sign_in(user)
    other = await browser.sign_in(user)
    signature = browser.cookies[SESSION_COOKIE].partition(".")[2]
    browser.cookies[SESSION_COOKIE] = f"{session.token}.{signature}"

    assert await browser.get("/get-session") == (200, None)
    assert (await browser.get("/list-sessions"))[0] == 401
    assert await browser.auth.get_session(browser.request()) is None
    assert await stored(adapter, session)
    assert await stored(adapter, other)


async def test_an_expired_session_is_rejected_and_removed(
    adapter: Adapter, browser: Browser, user: User
) -> None:
    session = await browser.sign_in(user)
    await change(adapter, session, expires_at=datetime.now(UTC) - timedelta(seconds=1))

    assert await browser.auth.get_session(browser.request()) is None
    assert (await browser.get("/list-sessions"))[0] == 401
    assert await stored(adapter, session)  # Only /get-session changes anything.

    assert await browser.get("/get-session") == (200, None)
    assert browser.set_cookies == CLEARED
    assert await stored(adapter, session) is None


async def test_a_deleted_session_clears_the_cookie(
    adapter: Adapter, browser: Browser, user: User
) -> None:
    session = await browser.sign_in(user)
    await adapter.delete("session", [Where("id", session.id)])

    assert await browser.get("/get-session") == (200, None)
    assert browser.set_cookies == CLEARED


@pytest.mark.parametrize(("used_for", "extended"), [(DAY * 0.9, False), (DAY * 1.1, True)])
async def test_get_session_extends_the_session_once_a_day(
    adapter: Adapter, browser: Browser, user: User, used_for: timedelta, extended: bool
) -> None:
    session = await browser.sign_in(user)
    expires_at = session.expires_at - used_for
    await change(adapter, session, expires_at=expires_at)

    # Reading the session in the application never extends it.
    current = await browser.auth.get_session(browser.request())
    assert current and current.session.expires_at == expires_at
    await browser.get("/get-session", disableRefresh="true")
    assert browser.set_cookies == []

    _, body = await browser.get("/get-session")
    after = await stored(adapter, session)
    assert after
    assert body["session"] == after.model_dump(mode="json")
    if extended:
        assert abs(after.expires_at - datetime.now(UTC) - 7 * DAY) < timedelta(seconds=30)
        assert after.updated_at > session.updated_at
        cookie = browser.cookies[SESSION_COOKIE]
        assert browser.set_cookies == [f"{SESSION_COOKIE}={cookie}; Max-Age=604800; {ATTRIBUTES}"]
    else:
        assert after.expires_at == expires_at
        assert browser.set_cookies == []


async def test_session_options_are_used(adapter: Adapter, user: User) -> None:
    options = SessionOptions(
        expires_in=timedelta(hours=1), update_age=timedelta(0), fresh_age=timedelta(0)
    )
    browser = Browser(make_auth(adapter, options))
    session = await browser.sign_in(user)
    assert "; Max-Age=3600; " in browser.set_cookies[0]
    assert abs(session.expires_at - session.created_at - timedelta(hours=1)) < timedelta(seconds=5)

    # With no update age, every call extends the session.
    _, body = await browser.get("/get-session")
    assert datetime.fromisoformat(body["session"]["expiresAt"]) >= session.expires_at.replace(
        microsecond=session.expires_at.microsecond // 1000 * 1000
    )
    assert len(browser.set_cookies) == 1

    await change(adapter, session, created_at=datetime.now(UTC) - 30 * DAY)
    assert (await browser.get("/list-sessions"))[0] == 200


async def test_a_session_revoked_while_it_is_extended_is_rejected(
    adapter: Adapter, browser: Browser, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = await browser.sign_in(user)
    await change(adapter, session, expires_at=session.expires_at - 2 * DAY)

    async def update(*args: object) -> None:
        return None

    monkeypatch.setattr(adapter, "update", update)

    status, body = await browser.get("/get-session")
    assert (status, body["code"]) == (401, "FAILED_TO_GET_SESSION")
    assert browser.set_cookies == CLEARED


async def test_an_expired_session_extended_by_another_request_is_kept(
    adapter: Adapter, browser: Browser, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = await browser.sign_in(user)
    await change(adapter, session, expires_at=datetime.now(UTC) - timedelta(seconds=1))
    find_one = adapter.find_one

    async def find_then_extend(model: str, where: list[Where]) -> Any:
        record = await find_one(model, where)
        if model == "user":
            await change(adapter, session, expires_at=datetime.now(UTC) + DAY)
        return record

    monkeypatch.setattr(adapter, "find_one", find_then_extend)
    await browser.get("/get-session")
    monkeypatch.undo()

    assert await stored(adapter, session)


async def test_database_errors_are_hidden(
    adapter: Adapter, browser: Browser, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    await browser.sign_in(user)

    async def find_one(*args: object) -> None:
        raise RuntimeError("database password")

    monkeypatch.setattr(adapter, "find_one", find_one)

    assert await browser.get("/get-session") == (
        500,
        {"code": "FAILED_TO_GET_SESSION", "message": "Failed to get session"},
    )
    assert browser.set_cookies == []


async def test_not_remembered_session(adapter: Adapter, browser: Browser, user: User) -> None:
    session = await browser.sign_in(user, remember=False)

    assert abs(session.expires_at - session.created_at - DAY) < timedelta(seconds=5)
    # Without Max-Age, the browser drops the cookies when it closes.
    assert browser.set_cookies == [
        f"{name}={browser.cookies[name]}; {ATTRIBUTES}"
        for name in (SESSION_COOKIE, REMEMBER_COOKIE)
    ]
    # Created by better-auth 1.7.32 with the same secret.
    assert browser.cookies[REMEMBER_COOKIE] == (
        "true.LrxJKa3x2eCRjNwwnr9kuw9J8F5SAHRXP10QjfJxfd0%3D"
    )

    await browser.get("/get-session")
    assert browser.set_cookies == []
    after = await stored(adapter, session)
    assert after and after.expires_at == session.expires_at

    await browser.sign_in(user)
    assert browser.set_cookies[1:] == [CLEARED[1]]


async def test_list_sessions(adapter: Adapter, browser: Browser, user: User) -> None:
    first = await browser.sign_in(user)
    expired = await browser.sign_in(user)
    await change(adapter, expired, expires_at=datetime.now(UTC) - timedelta(seconds=1))
    await Browser(browser.auth).sign_in(await add_user(adapter, "grace"))
    current = await browser.sign_in(user)

    status, body = await browser.get("/list-sessions")

    assert status == 200
    assert body == [item.model_dump(mode="json") for item in (first, current)]


async def test_list_sessions_needs_a_recent_sign_in(
    adapter: Adapter, browser: Browser, user: User
) -> None:
    session = await browser.sign_in(user)
    await change(adapter, session, created_at=datetime.now(UTC) - DAY)

    assert await browser.get("/list-sessions") == (
        403,
        {"code": "SESSION_NOT_FRESH", "message": "Session is not fresh"},
    )


async def test_revoke_another_session(adapter: Adapter, browser: Browser, user: User) -> None:
    other = await browser.sign_in(user)
    current = await browser.sign_in(user)

    assert await browser.post("/revoke-session", {"token": other.token}) == (200, {"status": True})
    assert browser.set_cookies == []
    assert await stored(adapter, other) is None
    assert await stored(adapter, current)


async def test_revoke_the_current_session(adapter: Adapter, browser: Browser, user: User) -> None:
    session = await browser.sign_in(user)

    assert await browser.post("/revoke-session", {"token": session.token}) == (
        200,
        {"status": True},
    )
    assert browser.set_cookies == CLEARED
    assert await stored(adapter, session) is None


async def test_users_cannot_revoke_each_others_sessions(
    adapter: Adapter, browser: Browser, user: User
) -> None:
    victim = await Browser(browser.auth).sign_in(await add_user(adapter, "grace"))
    await browser.sign_in(user)

    # The answer is the same as for a token that does not exist.
    for token in (victim.token, "unknown"):
        assert await browser.post("/revoke-session", {"token": token}) == (200, {"status": True})
    await browser.post("/revoke-other-sessions")
    await browser.post("/revoke-sessions")

    assert await stored(adapter, victim)


async def test_revoke_sessions(adapter: Adapter, browser: Browser, user: User) -> None:
    sessions = [await browser.sign_in(user) for _ in range(2)]

    assert await browser.post("/revoke-sessions") == (200, {"status": True})
    assert browser.set_cookies == CLEARED
    assert [await stored(adapter, session) for session in sessions] == [None, None]


async def test_revoke_other_sessions(adapter: Adapter, browser: Browser, user: User) -> None:
    other = await browser.sign_in(user)
    current = await browser.sign_in(user)

    assert await browser.post("/revoke-other-sessions") == (200, {"status": True})
    assert browser.set_cookies == []
    assert await stored(adapter, other) is None
    assert await stored(adapter, current)


@pytest.mark.parametrize("path", ["/revoke-session", "/revoke-sessions", "/revoke-other-sessions"])
async def test_revoking_needs_a_session(browser: Browser, path: str) -> None:
    assert await browser.post(path, {"token": "x"}) == (
        401,
        {"code": "UNAUTHORIZED", "message": "Unauthorized"},
    )
