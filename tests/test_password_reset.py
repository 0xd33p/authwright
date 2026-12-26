import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from authwright import (
    Auth,
    EmailPassword,
    PasswordResetEmail,
    RateLimitOptions,
    User,
)
from authwright.adapter import Adapter, Where
from authwright.fastapi import FastAPIAuth
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
EMAIL = "ada@example.com"
OLD, NEW = "password123", "a-new-password"
REQUESTED = {
    "status": True,
    "message": "If this email exists in our system, check your email for the reset link",
}


class Outbox:
    def __init__(self) -> None:
        self.sent: list[PasswordResetEmail] = []
        self.fails = False

    async def __call__(self, message: PasswordResetEmail) -> None:
        if self.fails:
            raise RuntimeError("the mail server is down")
        self.sent.append(message)


class App:
    """Calls `Auth` and runs the background work, as an integration does."""

    def __init__(
        self,
        adapter: Adapter | None = None,
        *,
        configured: bool = True,
        rate_limit: RateLimitOptions | None = None,
        **options: Any,
    ) -> None:
        self.adapter = adapter or MemoryAdapter()
        self.outbox = Outbox()
        if configured:
            options["send_reset_password"] = self.outbox
        self.auth = Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=self.adapter,
            email_password=EmailPassword(**options),
            rate_limit=rate_limit or RateLimitOptions(enabled=False),
        )

    async def request(
        self,
        method: str,
        path: str,
        body: object = None,
        *,
        query: dict[str, str] | None = None,
        run_background: bool = True,
    ) -> AuthResponse:
        response = await self.auth.handle(
            AuthRequest(
                method,
                f"/api/auth{path}",
                headers={"content-type": "application/json", "origin": ORIGIN},
                query=query or {},
                body=b"" if body is None else json.dumps(body).encode(),
                client_ip="192.0.2.1",
            )
        )
        if run_background:
            await response.run_background()
        return response

    async def sign_up(self) -> None:
        body = {"name": "Ada", "email": EMAIL, "password": OLD}
        assert (await self.request("POST", "/sign-up/email", body)).status == 200

    async def signs_in_with(self, password: str) -> bool:
        body = {"email": EMAIL, "password": password}
        return (await self.request("POST", "/sign-in/email", body)).status == 200

    async def ask(self, email: str = EMAIL, **extra: Any) -> AuthResponse:
        return await self.request("POST", "/request-password-reset", {"email": email, **extra})

    async def token(self) -> str:
        assert (await self.ask()).status == 200
        return self.outbox.sent[-1].token

    async def reset(self, token: str, password: str = NEW) -> AuthResponse:
        body = {"newPassword": password, "token": token}
        return await self.request("POST", "/reset-password", body)

    async def open_link(self, token: str, callback_url: str = "/new-password") -> AuthResponse:
        query = {"callbackURL": callback_url} if callback_url else {}
        return await self.request("GET", f"/reset-password/{token}", query=query)

    async def expire_tokens(self) -> None:
        past = datetime.now(UTC) - timedelta(seconds=1)
        await self.adapter.update_many("verification", [], {"expires_at": past})


def body_of(response: AuthResponse) -> Any:
    return json.loads(response.body)


def code_of(response: AuthResponse) -> tuple[int, str]:
    return response.status, body_of(response)["code"]


def location_of(response: AuthResponse) -> str:
    assert response.status == 302
    return dict(response.headers)["location"]


async def test_asking_answers_the_same_and_works_after_the_response(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_up()

    unknown = await app.request(
        "POST", "/request-password-reset", {"email": "no@example.com"}, run_background=False
    )
    known = await app.request(
        "POST", "/request-password-reset", {"email": "ADA@example.com"}, run_background=False
    )

    assert (unknown.status, unknown.body) == (known.status, known.body)
    assert body_of(known) == REQUESTED
    assert await adapter.count("verification") == 0  # Nothing happens while the caller waits.
    await unknown.run_background()
    await known.run_background()
    assert [message.user.email for message in app.outbox.sent] == [EMAIL]
    assert await adapter.count("verification") == 1


async def test_the_link_and_the_stored_token_match_upstream() -> None:
    app = App()
    await app.sign_up()

    await app.ask(redirectTo="/new-password?lang=en")

    [message] = app.outbox.sent
    link = urlsplit(message.url)
    assert link.path == f"/api/auth/reset-password/{message.token}"
    assert parse_qs(link.query) == {"callbackURL": ["/new-password?lang=en"]}
    assert len(message.token) == 24
    row = await app.adapter.find_one("verification", [])
    assert row is not None
    assert row["identifier"] == f"reset-password:{message.token}"
    assert row["value"] == message.user.id
    lifetime = row["expires_at"] - datetime.now(UTC)  # pyright: ignore[reportOperatorIssue, reportUnknownVariableType]
    assert timedelta(minutes=59) < lifetime <= timedelta(hours=1)


async def test_asking_removes_expired_tokens() -> None:
    app = App()
    await app.sign_up()
    await app.token()
    await app.expire_tokens()

    await app.token()

    assert await app.adapter.count("verification") == 1


async def test_a_mail_error_does_not_show(caplog: pytest.LogCaptureFixture) -> None:
    app = App()
    await app.sign_up()
    app.outbox.fails = True

    with caplog.at_level(logging.ERROR, "authwright.http"):
        response = await app.ask()

    assert body_of(response) == REQUESTED
    assert len(caplog.records) == 1


async def test_reset_has_to_be_configured() -> None:
    app = App(configured=False)

    assert code_of(await app.ask()) == (400, "RESET_PASSWORD_DISABLED")


@pytest.mark.parametrize("target", ["https://evil.example/x", "//evil.example"])
async def test_links_cannot_lead_elsewhere(target: str) -> None:
    app = App()
    await app.sign_up()
    token = await app.token()

    asked = await app.ask(redirectTo=target)
    opened = await app.open_link(token, target)

    assert asked.status == 403
    assert code_of(opened) == (403, "INVALID_CALLBACK_URL")
    assert len(app.outbox.sent) == 1


@pytest.mark.parametrize(
    ("callback_url", "expected"),
    [
        ("/new-password", "/new-password?token={}"),
        ("/p?a=1&token=old#top", "/p?a=1&token={}#top"),
    ],
)
async def test_opening_the_link_passes_the_token_on(callback_url: str, expected: str) -> None:
    app = App()
    await app.sign_up()
    token = await app.token()

    for _ in range(2):  # Looking does not use the token up.
        response = await app.open_link(token, callback_url)
        assert location_of(response) == expected.format(token)


async def test_opening_a_bad_link_says_so() -> None:
    app = App()
    await app.sign_up()
    token = await app.token()

    assert location_of(await app.open_link("wrong")) == "/new-password?error=INVALID_TOKEN"
    await app.expire_tokens()
    assert location_of(await app.open_link(token)) == "/new-password?error=INVALID_TOKEN"


async def test_the_link_needs_somewhere_to_go() -> None:
    app = App()

    assert code_of(await app.open_link("anything", "")) == (400, "VALIDATION_ERROR")


async def test_reset_sets_the_password(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_up()
    token = await app.token()

    response = await app.reset(token)

    assert (response.status, body_of(response)) == (200, {"status": True})
    assert await app.signs_in_with(NEW)
    assert not await app.signs_in_with(OLD)
    assert await adapter.count("account") == 1


async def test_the_token_can_be_in_the_query() -> None:
    app = App()
    await app.sign_up()
    query = {"token": await app.token()}

    response = await app.request("POST", "/reset-password", {"newPassword": NEW}, query=query)

    assert response.status == 200


async def test_a_token_works_once(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_up()
    token = await app.token()
    await app.reset(token)

    assert code_of(await app.reset(token, "yet-another-password")) == (400, "INVALID_TOKEN")
    assert await app.signs_in_with(NEW)


async def test_requests_that_arrive_together_use_a_token_once(adapter: Adapter) -> None:
    told: list[User] = []

    async def after(user: User) -> None:
        told.append(user)

    app = App(adapter, on_password_reset=after)
    await app.sign_up()
    token = await app.token()
    passwords = [f"new-password-{number}" for number in range(5)]

    responses = await asyncio.gather(*(app.reset(token, item) for item in passwords))

    assert sorted(response.status for response in responses) == [200, 400, 400, 400, 400]
    winner = [item.status for item in responses].index(200)
    assert await app.signs_in_with(passwords[winner])
    assert len(told) == 1


@pytest.mark.parametrize("token", ["", "wrong"])
async def test_a_wrong_token_is_refused(token: str) -> None:
    app = App()
    await app.sign_up()

    assert code_of(await app.reset(token)) == (400, "INVALID_TOKEN")
    assert await app.signs_in_with(OLD)


async def test_an_expired_token_is_refused(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_up()
    token = await app.token()
    await app.expire_tokens()

    assert code_of(await app.reset(token)) == (400, "INVALID_TOKEN")
    assert await app.signs_in_with(OLD)


async def test_the_lifetime_can_be_changed() -> None:
    app = App(reset_password_token_expires_in=timedelta(minutes=5))
    await app.sign_up()
    await app.token()

    row = await app.adapter.find_one("verification", [])

    assert row is not None
    assert row["expires_at"] - datetime.now(UTC) <= timedelta(minutes=5)  # pyright: ignore[reportOperatorIssue]
    with pytest.raises(ValueError):
        EmailPassword(reset_password_token_expires_in=timedelta(0))


@pytest.mark.parametrize(
    ("password", "code"), [("short", "PASSWORD_TOO_SHORT"), ("x" * 129, "PASSWORD_TOO_LONG")]
)
async def test_a_refused_password_keeps_the_token(password: str, code: str) -> None:
    app = App()
    await app.sign_up()
    token = await app.token()

    assert code_of(await app.reset(token, password)) == (400, code)
    assert (await app.reset(token)).status == 200


async def test_a_token_of_a_deleted_user_is_refused() -> None:
    app = App()
    await app.sign_up()
    token = await app.token()
    await app.adapter.delete("user", [Where("email", EMAIL)])

    assert code_of(await app.reset(token)) == (400, "USER_NOT_FOUND")


async def test_a_user_without_a_password_gets_one() -> None:
    app = App()
    await app.sign_up()
    await app.adapter.delete_many("account", [])  # As after signing up with another provider.
    token = await app.token()

    await app.reset(token)

    assert await app.signs_in_with(NEW)


async def test_sessions_stay_by_default() -> None:
    app = App()
    await app.sign_up()

    await app.reset(await app.token())

    assert await app.adapter.count("session") == 1


async def test_sessions_can_be_revoked(adapter: Adapter) -> None:
    app = App(adapter, revoke_sessions_on_password_reset=True)
    await app.sign_up()
    await app.signs_in_with(OLD)
    other = {"name": "Eve", "email": "eve@example.com", "password": OLD}
    await app.request("POST", "/sign-up/email", other)

    await app.reset(await app.token())

    assert await adapter.count("session") == 1  # Only the other user's.


async def test_a_failure_changes_nothing(adapter: Adapter, monkeypatch: pytest.MonkeyPatch) -> None:
    app = App(adapter, revoke_sessions_on_password_reset=True)
    await app.sign_up()
    token = await app.token()

    async def fail(*_: object) -> None:
        raise RuntimeError("the database went away")

    with monkeypatch.context() as patch:
        patch.setattr("authwright.password_reset._set_password", fail)
        assert (await app.reset(token)).status == 500

    assert await app.signs_in_with(OLD)
    assert (await app.reset(token)).status == 200


async def test_requests_are_limited() -> None:
    app = App(rate_limit=RateLimitOptions())

    statuses = [(await app.ask()).status for _ in range(4)]

    assert statuses == [200, 200, 200, 429]


async def test_the_flow_through_fastapi() -> None:
    app = App()
    await app.sign_up()
    web = FastAPI()
    web.include_router(FastAPIAuth(app.auth).router, prefix="/behind")

    async with AsyncClient(transport=ASGITransport(web), base_url=ORIGIN) as client:
        await client.post("/behind/api/auth/request-password-reset", json={"email": EMAIL})
        token = app.outbox.sent[0].token
        opened = await client.get(f"/behind/api/auth/reset-password/{token}?callbackURL=/new")
        done = await client.post(
            "/behind/api/auth/reset-password", json={"newPassword": NEW, "token": token}
        )
        document = (await client.get("/openapi.json")).json()

    assert opened.headers["location"] == f"/new?token={token}"
    assert done.status_code == 200
    operation = document["paths"]["/behind/api/auth/reset-password/{token}"]["get"]
    assert [item["name"] for item in operation["parameters"]] == ["token"]


@pytest.mark.parametrize("path", ["/reset-password/", "/reset-password/a/b"])
async def test_a_link_without_one_token_is_not_a_route(path: str) -> None:
    app = App()

    response = await app.request("GET", path, query={"callbackURL": "/new"})

    assert response.status == 404


async def test_a_reset_takes_over_an_account_that_someone_else_registered() -> None:
    """The advice in docs/email-verification.md relies on this."""
    app = App(revoke_sessions_on_password_reset=True)
    theirs = {"name": "Someone", "email": EMAIL, "password": OLD}
    assert (await app.request("POST", "/sign-up/email", theirs)).status == 200
    assert await app.adapter.count("session") == 1

    await app.request("POST", "/request-password-reset", {"email": EMAIL})
    body = {"token": app.outbox.sent[-1].token, "newPassword": NEW}
    assert (await app.request("POST", "/reset-password", body)).status == 200

    assert await app.adapter.count("session") == 0
    old = {"email": EMAIL, "password": OLD}
    assert (await app.request("POST", "/sign-in/email", old)).status == 401
