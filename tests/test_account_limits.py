import asyncio
import json
from datetime import timedelta
from typing import Any, Literal

import pytest

from authwright import (
    Auth,
    ChangeEmail,
    DeleteUser,
    EmailPassword,
    EmailVerification,
    RateLimitOptions,
    RateLimitRule,
    rate_limit,
)
from authwright.adapter import Adapter
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
PASSWORD = "password123"
EMAIL = "ada@example.com"
DEVICE = "__Secure-better-auth.known_device"
SESSION = "__Secure-better-auth.session_token"
WRONG = "wrong-password"


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000_000

    def __call__(self) -> int:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += int(timedelta(**kwargs).total_seconds() * 1000)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(rate_limit, "_now_ms", clock)
    return clock


class Browser:
    def __init__(self, app: "App") -> None:
        self.app = app
        self.cookies: dict[str, str] = {}

    async def post(self, path: str, body: object) -> AuthResponse:
        self.app.address += 1
        headers = {"origin": ORIGIN, "content-type": "application/json"}
        if self.cookies:
            headers["cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        # Every request comes from a new address, so that only the account limits apply.
        n = self.app.address
        response = await self.app.auth.handle(
            AuthRequest(
                "POST",
                f"/api/auth{path}",
                headers=headers,
                body=json.dumps(body).encode(),
                client_ip=f"10.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}",
            )
        )
        for name, value in response.headers:
            if name == "set-cookie":
                key, _, content = value.partition(";")[0].partition("=")
                self.cookies[key] = content
        for task in response.background:
            await task()
        return response

    async def sign_in(self, password: str = PASSWORD, email: str = EMAIL) -> int:
        response = await self.post("/sign-in/email", {"email": email, "password": password})
        return response.status

    async def sign_up(self, email: str = EMAIL) -> None:
        body = {"name": "Ada", "email": email, "password": PASSWORD}
        response = await self.post("/sign-up/email", body)
        assert response.status == 200, response.body


class App:
    def __init__(
        self,
        adapter: Adapter | None = None,
        *,
        limits: RateLimitOptions | None = None,
        **password: Any,
    ) -> None:
        self.adapter = adapter or MemoryAdapter()
        self.address = 0
        self.sent: list[tuple[str, str]] = []
        self.tokens: list[str] = []

        def sender(kind: str) -> Any:
            async def send(email: Any) -> None:
                self.sent.append((kind, email.user.email))
                self.tokens.append(email.token)

            return send

        async def existing(user: Any) -> None:
            self.sent.append(("existing", user.email))

        self.auth = Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=self.adapter,
            email_password=EmailPassword(
                send_reset_password=sender("reset"),
                on_existing_user_sign_up=existing,
                **password,
            ),
            email_verification=EmailVerification(
                send_verification_email=sender("verify"), send_on_sign_up=False
            ),
            change_email=ChangeEmail(send_confirmation=sender("confirm")),
            delete_user=DeleteUser(send_verification=sender("delete")),
            rate_limit=limits
            or RateLimitOptions(account=RateLimitRule(window=timedelta(minutes=15), max=3)),
        )

    def browser(self) -> Browser:
        return Browser(self)

    async def owner(self) -> Browser:
        browser = self.browser()
        await browser.sign_up()
        return browser


async def guess(app: App, times: int, email: str = EMAIL) -> list[int]:
    """Wrong passwords, each from a browser and an address of its own."""
    return [await app.browser().sign_in(WRONG, email) for _ in range(times)]


def test_the_defaults() -> None:
    options = RateLimitOptions()
    assert options.account == RateLimitRule(window=timedelta(minutes=15), max=10)
    assert options.recipient == RateLimitRule(window=timedelta(hours=1), max=5)


@pytest.mark.parametrize("email", [EMAIL, "nobody@example.com"])
async def test_guesses_from_many_addresses_are_stopped(adapter: Adapter, email: str) -> None:
    app = App(adapter)
    await app.owner()

    assert await guess(app, 4, email) == [401, 401, 401, 429]
    # The right password is refused too, and the case of the address does not matter.
    assert await app.browser().sign_in(PASSWORD, email.upper()) == 429


async def test_the_answer_says_how_long_to_wait(clock: Clock) -> None:
    app = App()
    await app.owner()
    await guess(app, 3)
    response = await app.browser().post("/sign-in/email", {"email": EMAIL, "password": WRONG})

    assert dict(response.headers)["retry-after"] == "900"
    assert dict(response.headers)["x-retry-after"] == "900"
    assert json.loads(response.body)["message"] == "Too many requests. Please try again later."

    clock.advance(minutes=15)
    assert await app.browser().sign_in() == 200


async def test_unknown_addresses_are_counted_one_by_one() -> None:
    app = App()
    assert await guess(app, 4, "one@example.com") == [401, 401, 401, 429]
    assert await guess(app, 1, "two@example.com") == [401]


async def test_other_accounts_are_not_affected() -> None:
    app = App()
    await app.owner()
    await app.browser().sign_up("grace@example.com")
    await guess(app, 4)
    assert await app.browser().sign_in(email="grace@example.com") == 200


@pytest.mark.parametrize("storage", ["memory", "database"])
async def test_the_right_password_does_not_count(
    adapter: Adapter, storage: Literal["memory", "database"]
) -> None:
    rule = RateLimitRule(window=timedelta(minutes=15), max=3)
    app = App(adapter, limits=RateLimitOptions(storage=storage, account=rule))
    await app.owner()
    for _ in range(5):
        assert await app.browser().sign_in() == 200
    # Nor does it give a guesser more tries.
    assert await guess(app, 2) == [401, 401]
    assert await app.browser().sign_in() == 200
    assert await guess(app, 2) == [401, 429]


async def test_the_owner_is_not_locked_out(adapter: Adapter) -> None:
    app = App(adapter)
    owner = await app.owner()
    assert DEVICE in owner.cookies
    await guess(app, 5)

    assert await owner.sign_in() == 200
    # A known browser has a limit of its own.
    assert [await owner.sign_in(WRONG) for _ in range(4)] == [401, 401, 401, 429]


async def test_signing_in_makes_a_browser_known() -> None:
    app = App()
    await app.owner()
    browser = app.browser()
    assert await browser.sign_in() == 200
    await guess(app, 5)
    assert await browser.sign_in() == 200


async def test_a_new_cookie_keeps_the_same_count() -> None:
    app = App()
    owner = await app.owner()
    first = owner.cookies[DEVICE]
    await owner.sign_in()
    assert owner.cookies[DEVICE] == first


@pytest.mark.parametrize("forgery", ["signature", "contents", "made up"])
async def test_a_forged_cookie_is_ignored(forgery: str) -> None:
    app = App()
    owner = await app.owner()
    await guess(app, 4)
    value = owner.cookies[DEVICE]
    changed = {
        "signature": value[:-6] + ("AAA%3D" if value[-6:] != "AAA%3D" else "BBB%3D"),
        "contents": value.replace("!", "!x", 1),
        "made up": "anything",
    }[forgery]
    assert changed != value
    owner.cookies[DEVICE] = changed
    assert await owner.sign_in() == 429


async def test_the_cookie_of_another_account_is_ignored() -> None:
    app = App()
    await app.owner()
    attacker = app.browser()
    await attacker.sign_up("eve@example.com")
    await guess(app, 4)
    assert await attacker.sign_in(WRONG) == 429


async def test_a_new_password_ends_older_cookies() -> None:
    app = App()
    old = await app.owner()
    other = app.browser()
    await other.sign_in()
    change = {"currentPassword": PASSWORD, "newPassword": "another-password"}
    assert (await old.post("/change-password", change)).status == 200
    await guess(app, 4)

    assert await other.sign_in("another-password") == 429
    # The browser that changed it stays known.
    assert await old.sign_in("another-password") == 200


async def test_a_password_reset_lets_the_owner_back_in() -> None:
    app = App()
    await app.owner()
    await guess(app, 4)
    browser = app.browser()
    await browser.post("/request-password-reset", {"email": EMAIL})
    body = {"token": app.tokens[-1], "newPassword": "another-password"}
    assert (await browser.post("/reset-password", body)).status == 200

    assert await browser.sign_in("another-password") == 200


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/verify-password", {"password": WRONG}),
        ("/change-password", {"currentPassword": WRONG, "newPassword": "another-password"}),
        ("/delete-user", {"password": WRONG}),
    ],
)
async def test_a_stolen_session_cannot_guess_without_end(path: str, body: dict[str, str]) -> None:
    app = App()
    owner = await app.owner()
    thief = app.browser()
    thief.cookies[SESSION] = owner.cookies[SESSION]

    statuses = [(await thief.post(path, body)).status for _ in range(4)]

    assert statuses == [400, 400, 400, 429]
    # Sign-in and the owner's browser are counted apart.
    assert await app.browser().sign_in() == 200
    response = await owner.post("/verify-password", {"password": PASSWORD})
    assert response.status == 200


async def test_simultaneous_guesses_all_count(adapter: Adapter) -> None:
    app = App(adapter)
    await app.owner()
    statuses = await asyncio.gather(*(app.browser().sign_in(WRONG) for _ in range(8)))
    assert sorted(statuses) == [401] * 3 + [429] * 5


@pytest.mark.parametrize(
    "limits", [RateLimitOptions(enabled=False), RateLimitOptions(account=None)]
)
async def test_the_account_limit_can_be_turned_off(limits: RateLimitOptions) -> None:
    app = App(limits=limits)
    owner = await app.owner()
    assert await guess(app, 20) == [401] * 20
    assert DEVICE not in owner.cookies


async def test_the_counts_can_be_in_the_database(adapter: Adapter) -> None:
    limits = RateLimitOptions(
        storage="database", account=RateLimitRule(window=timedelta(minutes=15), max=3)
    )
    app = App(adapter, limits=limits)
    owner = await app.owner()
    assert await guess(app, 4) == [401, 401, 401, 429]
    assert await owner.sign_in() == 200
    keys = [str(row["key"]) for row in await adapter.find_many("rate_limit", [])]
    assert any(key.startswith("account|") for key in keys)
    assert not any(EMAIL in key for key in keys)


@pytest.mark.parametrize(
    ("path", "kind"),
    [("/request-password-reset", "reset"), ("/send-verification-email", "verify")],
)
async def test_one_address_gets_only_so_many_emails(
    adapter: Adapter, clock: Clock, path: str, kind: str
) -> None:
    app = App(adapter)
    await app.owner()

    responses = [await app.browser().post(path, {"email": EMAIL}) for _ in range(8)]

    # The answer is the same whether or not an email goes out.
    assert {(r.status, r.body) for r in responses} == {(200, responses[0].body)}
    assert app.sent == [(kind, EMAIL)] * 5
    clock.advance(hours=1)
    await app.browser().post(path, {"email": EMAIL})
    assert len(app.sent) == 6


async def test_each_kind_of_email_is_counted_apart() -> None:
    app = App()
    await app.owner()
    for _ in range(6):
        await app.browser().post("/request-password-reset", {"email": EMAIL})
    await app.browser().post("/send-verification-email", {"email": EMAIL})
    assert app.sent[-1] == ("verify", EMAIL)


async def test_a_signed_in_user_cannot_flood_their_address() -> None:
    app = App()
    owner = await app.owner()
    for path, body in (
        ("/send-verification-email", {"email": EMAIL}),
        ("/delete-user", {}),
    ):
        app.sent.clear()
        for _ in range(8):
            assert (await owner.post(path, body)).status == 200
        assert len(app.sent) == 5


async def test_changing_address_cannot_flood_someone() -> None:
    app = App()
    owner = await app.owner()
    for _ in range(8):
        response = await owner.post("/change-email", {"newEmail": "victim@example.com"})
        assert response.status == 200
    assert app.sent == [("verify", "victim@example.com")] * 5


async def test_sign_up_cannot_flood_the_owner_of_an_address() -> None:
    app = App(require_email_verification=True)
    await app.owner()
    app.sent.clear()
    for _ in range(8):
        await app.browser().sign_up()
    assert app.sent == [("existing", EMAIL)] * 5


@pytest.mark.parametrize(
    "limits", [RateLimitOptions(enabled=False), RateLimitOptions(recipient=None)]
)
async def test_the_email_limit_can_be_turned_off(limits: RateLimitOptions) -> None:
    app = App(limits=limits)
    await app.owner()
    for _ in range(8):
        await app.browser().post("/request-password-reset", {"email": EMAIL})
    assert len(app.sent) == 8
