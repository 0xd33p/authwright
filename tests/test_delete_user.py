import asyncio
import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import pytest

from authwright import (
    AccountDeletionEmail,
    Auth,
    DeleteUser,
    EmailPassword,
    PasswordResetEmail,
    RateLimitOptions,
    SessionOptions,
    User,
)
from authwright.adapter import Adapter, Operations, Where
from authwright.http import APIError, AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
EMAIL, PASSWORD = "ada@example.com", "password123"
MODELS = ("user", "account", "session", "verification")


class App:
    def __init__(
        self,
        adapter: Adapter | None = None,
        *,
        enabled: bool = True,
        confirm: bool = False,
        refuse: bool = False,
        fresh_age: timedelta = timedelta(days=1),
    ) -> None:
        self.adapter = adapter or MemoryAdapter()
        self.refuse = refuse
        self.sent: list[AccountDeletionEmail] = []
        self.before: list[User] = []
        self.after: list[User] = []
        self.auth = Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=self.adapter,
            email_password=EmailPassword(send_reset_password=self._reset),
            session=SessionOptions(fresh_age=fresh_age),
            delete_user=DeleteUser(
                send_verification=self._send if confirm else None,
                before_delete=self._before,
                after_delete=self._after,
            )
            if enabled
            else None,
            rate_limit=RateLimitOptions(enabled=False),
        )

    async def _send(self, message: AccountDeletionEmail) -> None:
        self.sent.append(message)

    async def _reset(self, message: PasswordResetEmail) -> None:
        pass

    async def _before(self, user: User) -> None:
        if self.refuse:
            raise APIError(400, "HAS_SUBSCRIPTION", "Cancel the subscription first")
        self.before.append(user)

    async def _after(self, user: User) -> None:
        self.after.append(user)

    async def rows(self) -> list[int]:
        return [await self.adapter.count(model) for model in MODELS]

    async def age_sessions(self, age: timedelta) -> None:
        await self.adapter.update_many("session", [], {"created_at": datetime.now(UTC) - age})


class Browser:
    def __init__(self, app: App) -> None:
        self.auth = app.auth
        self.cookies: dict[str, str] = {}

    async def request(
        self, path: str, body: object = None, *, query: dict[str, str] | None = None
    ) -> AuthResponse:
        headers = {
            "content-type": "application/json",
            "origin": ORIGIN,
            "cookie": "; ".join(f"{name}={value}" for name, value in self.cookies.items()),
        }
        response = await self.auth.handle(
            AuthRequest(
                "GET" if body is None else "POST",
                f"/api/auth{path}",
                headers=headers,
                query=query or {},
                body=b"" if body is None else json.dumps(body).encode(),
            )
        )
        await response.run_background()
        for name, header in response.headers:
            if name == "set-cookie":
                cookie, _, value = header.partition(";")[0].partition("=")
                if value:
                    self.cookies[cookie] = value
                else:
                    self.cookies.pop(cookie, None)
        return response

    async def open(self, url: str) -> AuthResponse:
        parts = urlsplit(url)
        return await self.request(
            parts.path.removeprefix("/api/auth"), query=dict(parse_qsl(parts.query))
        )

    async def sign_up(self, email: str = EMAIL) -> None:
        body = {"name": "Ada", "email": email, "password": PASSWORD}
        assert (await self.request("/sign-up/email", body)).status == 200

    async def delete(self, **body: str) -> AuthResponse:
        return await self.request("/delete-user", body)


def body_of(response: AuthResponse) -> Any:
    return json.loads(response.body)


def code_of(response: AuthResponse) -> tuple[int, str]:
    return response.status, body_of(response)["code"]


async def signed_up(app: App) -> Browser:
    browser = Browser(app)
    await browser.sign_up()
    return browser


async def test_everything_of_the_user_is_deleted(adapter: Adapter) -> None:
    app = App(adapter)
    browser = await signed_up(app)
    await Browser(app).request("/sign-in/email", {"email": EMAIL, "password": PASSWORD})
    await browser.request("/request-password-reset", {"email": EMAIL})
    await Browser(app).sign_up("eve@example.com")

    response = await browser.delete()

    assert (response.status, body_of(response)) == (
        200,
        {"success": True, "message": "User deleted"},
    )
    assert await app.rows() == [1, 1, 1, 0]
    assert browser.cookies == {}
    assert [user.email for user in app.before] == [EMAIL]
    assert [user.email for user in app.after] == [EMAIL]
    await browser.sign_up()  # The address is free again.


async def test_deletion_is_off_by_default() -> None:
    app = App(enabled=False)
    browser = await signed_up(app)

    assert code_of(await browser.delete()) == (404, "NOT_FOUND")
    callback = await browser.request("/delete-user/callback", query={"token": "x"})
    assert code_of(callback) == (404, "NOT_FOUND")
    assert await app.rows() == [1, 1, 1, 0]


async def test_a_session_is_needed() -> None:
    app = App()
    await signed_up(app)

    response = await Browser(app).delete(password=PASSWORD)

    assert code_of(response) == (401, "UNAUTHORIZED")
    assert await app.rows() == [1, 1, 1, 0]


async def test_an_old_session_needs_the_password() -> None:
    app = App()
    browser = await signed_up(app)
    await app.age_sessions(timedelta(days=2))

    assert code_of(await browser.delete()) == (400, "SESSION_EXPIRED")
    assert await app.rows() == [1, 1, 1, 0]

    assert (await browser.delete(password=PASSWORD)).status == 200
    assert await app.rows() == [0, 0, 0, 0]


async def test_the_freshness_check_can_be_turned_off() -> None:
    app = App(fresh_age=timedelta(0))
    browser = await signed_up(app)
    await app.age_sessions(timedelta(days=2))

    assert (await browser.delete()).status == 200


@pytest.mark.parametrize(
    ("password", "code"),
    [("wrong-password", "INVALID_PASSWORD"), ("x" * 129, "PASSWORD_TOO_LONG")],
)
async def test_a_wrong_password_deletes_nothing(password: str, code: str) -> None:
    app = App()
    browser = await signed_up(app)

    assert code_of(await browser.delete(password=password)) == (400, code)
    assert await app.rows() == [1, 1, 1, 0]


async def test_an_account_without_a_password() -> None:
    app = App()
    browser = await signed_up(app)
    await app.adapter.delete_many("account", [])

    response = await browser.delete(password=PASSWORD)

    assert code_of(response) == (400, "CREDENTIAL_ACCOUNT_NOT_FOUND")


async def test_the_emailed_link_completes_the_deletion(adapter: Adapter) -> None:
    app = App(adapter, confirm=True)
    browser = await signed_up(app)

    response = await browser.delete(password=PASSWORD, callbackURL="/bye")

    assert body_of(response) == {"success": True, "message": "Verification email sent"}
    assert await app.rows() == [1, 1, 1, 1]
    [message] = app.sent
    assert message.user.email == EMAIL

    opened = await browser.open(message.url)

    assert (opened.status, dict(opened.headers)["location"]) == (302, "/bye")
    assert await app.rows() == [0, 0, 0, 0]
    assert browser.cookies == {}


async def test_the_token_can_be_sent_instead() -> None:
    app = App(confirm=True)
    browser = await signed_up(app)
    await browser.delete()

    response = await browser.delete(token=app.sent[0].token)

    assert body_of(response)["message"] == "User deleted"
    assert await app.rows() == [0, 0, 0, 0]


async def test_the_link_needs_the_session_of_its_owner(adapter: Adapter) -> None:
    app = App(adapter, confirm=True)
    browser = await signed_up(app)
    await browser.delete()
    eve = Browser(app)
    await eve.sign_up("eve@example.com")
    url = app.sent[0].url

    assert code_of(await Browser(app).open(url)) == (404, "FAILED_TO_GET_USER_INFO")
    assert code_of(await eve.open(url)) == (404, "INVALID_TOKEN")
    assert await adapter.count("user") == 2

    assert (await browser.open(url)).status == 302  # Still usable by its owner.


async def test_a_link_works_for_a_limited_time() -> None:
    app = App(confirm=True)
    browser = await signed_up(app)
    await browser.delete()
    row = await app.adapter.find_one("verification", [])
    assert row is not None
    expires_at = row["expires_at"]
    assert isinstance(expires_at, datetime)
    assert timedelta(hours=23) < expires_at - datetime.now(UTC) <= timedelta(days=1)
    await app.adapter.update_many("verification", [], {"expires_at": datetime.now(UTC)})

    assert code_of(await browser.open(app.sent[0].url)) == (404, "INVALID_TOKEN")
    assert await app.adapter.count("user") == 1


async def test_requests_that_share_a_token_delete_once(adapter: Adapter) -> None:
    app = App(adapter, confirm=True)
    browser = await signed_up(app)
    await browser.delete()
    token = app.sent[0].token
    cookies = dict(browser.cookies)

    async def open_once() -> AuthResponse:
        other = Browser(app)
        other.cookies = dict(cookies)
        return await other.delete(token=token)

    responses = await asyncio.gather(*(open_once() for _ in range(5)))

    statuses = [response.status for response in responses]
    assert statuses.count(200) == 1
    assert set(statuses) <= {200, 401, 404}
    assert [len(app.before), len(app.after)] == [1, 1]


class DeletedMeanwhile(MemoryAdapter):
    """Removes the user just before the next transaction."""

    armed = False

    @asynccontextmanager
    async def transaction(self) -> AsyncGenerator[Operations]:
        if self.armed:
            self.armed = False
            await self.delete_many("user", [])
        async with super().transaction() as operations:
            yield operations


async def test_after_delete_runs_only_for_the_request_that_deleted() -> None:
    adapter = DeletedMeanwhile()
    app = App(adapter)
    browser = await signed_up(app)
    adapter.armed = True

    assert (await browser.delete()).status == 200
    assert app.after == []


class FailsToDeleteUsers(MemoryAdapter):
    @asynccontextmanager
    async def transaction(self) -> AsyncGenerator[Operations]:
        async with super().transaction() as operations:
            original = operations.delete_many

            async def delete_many(model: str, where: list[Where]) -> int:
                if model == "user":
                    raise RuntimeError("The database is gone")
                return await original(model, where)

            operations.delete_many = delete_many  # pyright: ignore[reportAttributeAccessIssue]
            yield operations


async def test_a_failure_keeps_everything() -> None:
    app = App(FailsToDeleteUsers())
    browser = await signed_up(app)

    response = await browser.delete()

    assert response.status == 500
    assert await app.rows() == [1, 1, 1, 0]
    assert app.after == []


async def test_before_delete_can_refuse() -> None:
    app = App(refuse=True)
    browser = await signed_up(app)

    assert code_of(await browser.delete()) == (400, "HAS_SUBSCRIPTION")
    assert await app.rows() == [1, 1, 1, 0]


async def test_a_foreign_callback_url_is_refused() -> None:
    app = App(confirm=True)
    browser = await signed_up(app)

    response = await browser.delete(callbackURL="https://evil.example")

    assert response.status == 403
    assert app.sent == []


async def test_the_link_checks_where_it_redirects() -> None:
    app = App(confirm=True)
    browser = await signed_up(app)
    await browser.delete()
    query = {"token": app.sent[0].token, "callbackURL": "https://evil.example"}

    response = await browser.request("/delete-user/callback", query=query)

    assert response.status == 403
    assert await app.adapter.count("user") == 1


async def test_the_link_needs_a_token() -> None:
    browser = await signed_up(App(confirm=True))

    response = await browser.request("/delete-user/callback")

    assert code_of(response) == (400, "VALIDATION_ERROR")


def test_the_lifetime_must_be_positive() -> None:
    with pytest.raises(ValueError, match="token_expires_in"):
        DeleteUser(token_expires_in=timedelta(0))
