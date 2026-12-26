import asyncio
import json
from typing import Any

import pytest

from authwright import Account, Auth, EmailPassword, RateLimitOptions, ScryptHasher
from authwright.adapter import Adapter, Where
from authwright.credentials import find_credential_account
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
EMAIL = "ada@example.com"
OLD, NEW = "password123", "a-new-password"
SESSION = "__Secure-better-auth.session_token"


class Browser:
    """One device, which keeps its cookies."""

    def __init__(self, auth: Auth) -> None:
        self.auth = auth
        self.cookies: dict[str, str] = {}

    async def request(self, path: str, body: object = None, method: str = "POST") -> AuthResponse:
        headers = {
            "content-type": "application/json",
            "origin": ORIGIN,
            "cookie": "; ".join(f"{name}={value}" for name, value in self.cookies.items()),
        }
        response = await self.auth.handle(
            AuthRequest(
                method,
                f"/api/auth{path}",
                headers=headers,
                body=b"" if body is None else json.dumps(body).encode(),
            )
        )
        for name, header in response.headers:
            if name == "set-cookie":
                cookie, _, value = header.partition(";")[0].partition("=")
                if value:
                    self.cookies[cookie] = value
                else:
                    self.cookies.pop(cookie, None)
        return response

    async def sign_up(self, email: str = EMAIL) -> None:
        body = {"name": "Ada", "email": email, "password": OLD}
        assert (await self.request("/sign-up/email", body)).status == 200

    async def sign_in(self, password: str = OLD, **extra: object) -> AuthResponse:
        body = {"email": EMAIL, "password": password, **extra}
        return await self.request("/sign-in/email", body)

    async def change(self, current: str = OLD, new: str = NEW, **extra: object) -> AuthResponse:
        body = {"currentPassword": current, "newPassword": new, **extra}
        return await self.request("/change-password", body)

    async def check(self, password: str) -> AuthResponse:
        return await self.request("/verify-password", {"password": password})

    async def signed_in(self) -> bool:
        response = await self.request("/get-session", method="GET")
        return bool(json.loads(response.body))


def make_auth(
    adapter: Adapter | None = None, *, password: bool = True, hasher: ScryptHasher | None = None
) -> Auth:
    return Auth(
        secret=SECRET,
        base_url=ORIGIN,
        adapter=adapter or MemoryAdapter(),
        email_password=EmailPassword(hasher=hasher or ScryptHasher()) if password else None,
        rate_limit=RateLimitOptions(enabled=False),
    )


def body_of(response: AuthResponse) -> Any:
    return json.loads(response.body)


def code_of(response: AuthResponse) -> tuple[int, str]:
    return response.status, body_of(response)["code"]


async def test_the_password_changes(adapter: Adapter) -> None:
    auth = make_auth(adapter)
    browser, other = Browser(auth), Browser(auth)
    await browser.sign_up()
    await other.sign_in()
    cookie = browser.cookies[SESSION]

    response = await browser.change()

    assert response.status == 200
    assert body_of(response)["token"] is None
    assert body_of(response)["user"]["email"] == EMAIL
    assert browser.cookies[SESSION] == cookie
    assert await other.signed_in()
    assert (await Browser(auth).sign_in(NEW)).status == 200
    assert (await Browser(auth).sign_in(OLD)).status == 401


async def test_other_devices_can_be_signed_out(adapter: Adapter) -> None:
    auth = make_auth(adapter)
    browser, other, stranger = Browser(auth), Browser(auth), Browser(auth)
    await browser.sign_up()
    await other.sign_in()
    await stranger.sign_up("eve@example.com")
    cookie = browser.cookies[SESSION]

    response = await browser.change(revokeOtherSessions=True)

    assert body_of(response)["token"]
    assert browser.cookies[SESSION] != cookie
    assert await browser.signed_in()
    assert not await other.signed_in()
    assert await stranger.signed_in()
    assert await adapter.count("session") == 2


async def test_a_session_that_is_not_remembered_stays_so() -> None:
    browser = Browser(make_auth())
    await browser.sign_up()
    await browser.sign_in(rememberMe=False)

    response = await browser.change(revokeOtherSessions=True)

    cookies = [value for name, value in response.headers if name == "set-cookie"]
    assert cookies
    assert not any("Max-Age" in value for value in cookies)


@pytest.mark.parametrize("revoke", [False, True])
async def test_a_wrong_current_password_changes_nothing(adapter: Adapter, revoke: bool) -> None:
    auth = make_auth(adapter)
    browser, other = Browser(auth), Browser(auth)
    await browser.sign_up()
    await other.sign_in()

    response = await browser.change("wrong-password", revokeOtherSessions=revoke)

    assert code_of(response) == (400, "INVALID_PASSWORD")
    assert (await Browser(auth).sign_in(OLD)).status == 200
    assert await other.signed_in()


@pytest.mark.parametrize(
    ("current", "new", "code"),
    [
        (OLD, "short", "PASSWORD_TOO_SHORT"),
        (OLD, "x" * 129, "PASSWORD_TOO_LONG"),
        ("x" * 129, NEW, "PASSWORD_TOO_LONG"),
    ],
)
async def test_password_lengths_are_checked(current: str, new: str, code: str) -> None:
    browser = Browser(make_auth())
    await browser.sign_up()

    assert code_of(await browser.change(current, new)) == (400, code)


async def test_an_account_without_a_password_cannot_change_it() -> None:
    adapter = MemoryAdapter()
    browser = Browser(make_auth(adapter))
    await browser.sign_up()
    await adapter.delete_many("account", [])  # As after signing up with another provider.

    assert code_of(await browser.change()) == (400, "CREDENTIAL_ACCOUNT_NOT_FOUND")
    assert code_of(await browser.check(OLD)) == (400, "INVALID_PASSWORD")


async def test_a_reset_in_the_meantime_wins(adapter: Adapter) -> None:
    class ResetsWhileHashing(ScryptHasher):
        reset_first = False

        async def hash(self, password: str) -> str:
            if self.reset_first:
                reset = await super().hash("set-by-a-reset")
                await adapter.update_many("account", [], {"password": reset})
            return await super().hash(password)

    hasher = ResetsWhileHashing()
    auth = make_auth(adapter, hasher=hasher)
    browser = Browser(auth)
    await browser.sign_up()
    ResetsWhileHashing.reset_first = True

    response = await browser.change(revokeOtherSessions=True)
    ResetsWhileHashing.reset_first = False

    assert code_of(response) == (400, "INVALID_PASSWORD")
    assert (await Browser(auth).sign_in("set-by-a-reset")).status == 200
    assert await browser.signed_in()


async def test_changes_that_arrive_together_leave_one_password(adapter: Adapter) -> None:
    auth = make_auth(adapter)
    browser = Browser(auth)
    await browser.sign_up()
    passwords = [f"new-password-{number}" for number in range(4)]

    responses = await asyncio.gather(*(browser.change(new=item) for item in passwords))

    statuses = [response.status for response in responses]
    assert statuses.count(200) == 1
    assert set(statuses) <= {200, 400}
    assert (await Browser(auth).sign_in(passwords[statuses.index(200)])).status == 200


async def test_verify_password(adapter: Adapter) -> None:
    browser = Browser(make_auth(adapter))
    await browser.sign_up()

    good = await browser.check(OLD)

    assert (good.status, body_of(good)) == (200, {"status": True})
    assert code_of(await browser.check("wrong-password")) == (400, "INVALID_PASSWORD")
    assert code_of(await browser.check("x" * 129)) == (400, "PASSWORD_TOO_LONG")


@pytest.mark.parametrize("call", ["change", "check"])
async def test_a_session_is_needed(call: str, adapter: Adapter) -> None:
    auth = make_auth(adapter)
    await Browser(auth).sign_up()
    stranger = Browser(auth)

    response = await (stranger.change() if call == "change" else stranger.check(OLD))

    assert code_of(response) == (401, "UNAUTHORIZED")
    assert await adapter.count("account", [Where("provider_id", "credential")]) == 1


async def test_email_and_password_must_be_on() -> None:
    browser = Browser(make_auth(password=False))

    assert code_of(await browser.check(OLD)) == (400, "EMAIL_PASSWORD_DISABLED")
    assert code_of(await browser.change()) == (400, "EMAIL_PASSWORD_DISABLED")


async def test_the_password_account_must_belong_to_the_user() -> None:
    adapter = MemoryAdapter()
    # Damaged data: the account names one user and belongs to another.
    account = Account(user_id="eve", provider_id="credential", account_id="ada", password="x")
    await adapter.create("account", account.to_record())

    assert await find_credential_account(adapter, "ada") is None
