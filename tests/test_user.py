import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import jwt
import pytest

from authwright import (
    Auth,
    ChangeEmail,
    ChangeEmailConfirmation,
    EmailPassword,
    EmailVerification,
    PasswordResetEmail,
    RateLimitOptions,
    User,
    VerificationEmail,
)
from authwright.adapter import Adapter, Operations, Where
from authwright.email_verification import create_verification_token
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
EMAIL, NEW = "ada@example.com", "ada@new.example.com"
PASSWORD = "password123"


class App:
    def __init__(
        self,
        adapter: Adapter | None = None,
        *,
        change_email: bool = True,
        confirm: bool = False,
        verification: bool = True,
        rate_limit: bool = False,
    ) -> None:
        self.adapter = adapter or MemoryAdapter()
        self.sent: list[VerificationEmail] = []
        self.confirmations: list[ChangeEmailConfirmation] = []
        self.resets: list[PasswordResetEmail] = []
        self.verified: list[User] = []
        self.auth = Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=self.adapter,
            email_password=EmailPassword(send_reset_password=self._reset),
            email_verification=EmailVerification(
                send_verification_email=self._send,
                after_email_verification=self._verified,
                send_on_sign_up=False,
            )
            if verification
            else None,
            change_email=ChangeEmail(send_confirmation=self._confirm if confirm else None)
            if change_email
            else None,
            rate_limit=RateLimitOptions(enabled=rate_limit),
        )

    async def _send(self, message: VerificationEmail) -> None:
        self.sent.append(message)

    async def _confirm(self, message: ChangeEmailConfirmation) -> None:
        self.confirmations.append(message)

    async def _reset(self, message: PasswordResetEmail) -> None:
        self.resets.append(message)

    async def _verified(self, user: User) -> None:
        self.verified.append(user)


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
                self.cookies[cookie] = value
        return response

    async def open(self, url: str) -> AuthResponse:
        """Follow a link from an email."""
        parts = urlsplit(url)
        return await self.request(
            parts.path.removeprefix("/api/auth"), query=dict(parse_qsl(parts.query))
        )

    async def sign_up(self, email: str = EMAIL) -> None:
        body = {"name": "Ada", "email": email, "password": PASSWORD}
        assert (await self.request("/sign-up/email", body)).status == 200

    async def change_email(self, new: str = NEW, **extra: str) -> AuthResponse:
        return await self.request("/change-email", {"newEmail": new, **extra})

    async def user(self) -> Any:
        return body_of(await self.request("/get-session"))["user"]


def body_of(response: AuthResponse) -> Any:
    return json.loads(response.body)


def code_of(response: AuthResponse) -> tuple[int, str]:
    return response.status, body_of(response)["code"]


def location_of(response: AuthResponse) -> str:
    return dict(response.headers)["location"]


async def signed_up(app: App, *, verified: bool = False) -> Browser:
    browser = Browser(app)
    await browser.sign_up()
    if verified:
        await app.adapter.update("user", [Where("email", EMAIL)], {"email_verified": True})
    return browser


async def test_the_profile_can_be_edited(adapter: Adapter) -> None:
    app = App(adapter)
    browser = await signed_up(app)
    other = Browser(app)
    await other.sign_up("eve@example.com")
    before = await browser.user()

    response = await browser.request(
        "/update-user", {"name": "Ada Lovelace", "image": "https://example.com/a.png"}
    )

    assert (response.status, body_of(response)) == (200, {"status": True})
    after = await browser.user()
    assert after["name"] == "Ada Lovelace"
    assert after["image"] == "https://example.com/a.png"
    assert after["updatedAt"] >= before["updatedAt"]
    assert (await other.user())["name"] == "Ada"


async def test_the_image_can_be_removed_without_touching_the_name() -> None:
    browser = await signed_up(App())
    await browser.request("/update-user", {"image": "https://example.com/a.png"})

    await browser.request("/update-user", {"image": None})

    user = await browser.user()
    assert (user["name"], user["image"]) == ("Ada", None)


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"email": NEW}, "EMAIL_CAN_NOT_BE_UPDATED"),
        ({"email": NEW, "name": "Eve"}, "EMAIL_CAN_NOT_BE_UPDATED"),
        ({}, "NO_FIELDS_TO_UPDATE"),
        ({"emailVerified": True, "id": "1"}, "NO_FIELDS_TO_UPDATE"),
        ({"name": 1}, "VALIDATION_ERROR"),
        ({"name": None}, "VALIDATION_ERROR"),
    ],
)
async def test_updates_that_are_refused(body: dict[str, object], code: str) -> None:
    browser = await signed_up(App())

    assert code_of(await browser.request("/update-user", body)) == (400, code)
    user = await browser.user()
    assert (user["name"], user["email"], user["emailVerified"]) == ("Ada", EMAIL, False)


@pytest.mark.parametrize(
    ("path", "body"), [("/update-user", {"name": "Eve"}), ("/change-email", {"newEmail": NEW})]
)
async def test_a_session_is_needed(path: str, body: dict[str, str]) -> None:
    app = App()
    await signed_up(app)

    response = await Browser(app).request(path, body)

    assert code_of(response) == (401, "UNAUTHORIZED")
    assert app.sent == []


async def test_the_address_changes_only_after_the_new_one_is_confirmed(adapter: Adapter) -> None:
    app = App(adapter)
    browser = await signed_up(app)

    response = await browser.change_email("Ada@New.example.com", callbackURL="/done")

    assert (response.status, body_of(response)) == (200, {"status": True})
    assert (await browser.user())["email"] == EMAIL
    [message] = app.sent
    assert message.user.email == NEW

    opened = await browser.open(message.url)

    assert (opened.status, location_of(opened)) == (302, "/done")
    user = await browser.user()
    assert (user["email"], user["emailVerified"]) == (NEW, False)
    assert app.verified == []
    sign_in = {"email": NEW, "password": PASSWORD}
    assert (await Browser(app).request("/sign-in/email", sign_in)).status == 200


async def test_the_link_works_once() -> None:
    app = App()
    browser = await signed_up(app)
    await browser.change_email()
    url = app.sent[0].url
    await browser.open(url)

    again = await browser.open(url)

    assert location_of(again) == "/?error=INVALID_TOKEN"
    assert (await browser.user())["email"] == NEW


async def test_a_verified_user_stays_verified() -> None:
    app = App()
    browser = await signed_up(app, verified=True)
    await browser.change_email()

    await browser.open(app.sent[0].url)

    assert (await browser.user())["emailVerified"] is True
    assert [user.email for user in app.verified] == [NEW]


async def test_the_current_address_is_asked_first(adapter: Adapter) -> None:
    app = App(adapter, confirm=True)
    browser = await signed_up(app, verified=True)

    await browser.change_email(callbackURL="/done")

    assert app.sent == []
    [confirmation] = app.confirmations
    assert (confirmation.user.email, confirmation.new_email) == (EMAIL, NEW)

    approved = await browser.open(confirmation.url)

    assert location_of(approved) == "/done"
    assert (await browser.user())["email"] == EMAIL
    [message] = app.sent
    assert message.user.email == NEW

    await browser.open(message.url)

    assert (await browser.user())["email"] == NEW


async def test_an_unverified_address_is_not_asked() -> None:
    app = App(confirm=True)
    browser = await signed_up(app)

    await browser.change_email()

    assert app.confirmations == []
    assert [message.user.email for message in app.sent] == [NEW]


async def test_a_taken_address_gets_the_same_answer_and_no_email(adapter: Adapter) -> None:
    app = App(adapter)
    await Browser(app).sign_up(NEW)
    browser = await signed_up(app)

    response = await browser.change_email()

    assert (response.status, body_of(response)) == (200, {"status": True})
    assert app.sent == []
    assert (await browser.user())["email"] == EMAIL


async def test_an_address_taken_before_the_link_is_opened_stays_taken(adapter: Adapter) -> None:
    app = App(adapter)
    browser = await signed_up(app)
    await browser.change_email()
    await Browser(app).sign_up(NEW)

    opened = await browser.open(app.sent[0].url)

    assert location_of(opened) == "/?error=USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL"
    assert (await browser.user())["email"] == EMAIL


async def test_the_link_opens_without_a_session_and_signs_nobody_in() -> None:
    app = App()
    browser = await signed_up(app)
    await browser.change_email()
    elsewhere = Browser(app)

    opened = await elsewhere.open(app.sent[0].url)

    assert location_of(opened) == "/"
    assert elsewhere.cookies == {}
    assert (await browser.user())["email"] == NEW


async def test_another_user_cannot_open_the_link() -> None:
    app = App()
    browser = await signed_up(app)
    await browser.change_email()
    eve = Browser(app)
    await eve.sign_up("eve@example.com")

    opened = await eve.open(app.sent[0].url)

    assert location_of(opened) == "/?error=INVALID_USER"
    assert (await browser.user())["email"] == EMAIL


async def test_reset_links_sent_to_the_old_address_stop_working(adapter: Adapter) -> None:
    app = App(adapter)
    browser = await signed_up(app)
    await browser.request("/request-password-reset", {"email": EMAIL})
    await browser.change_email()

    await browser.open(app.sent[0].url)

    body = {"token": app.resets[0].token, "newPassword": "set-by-the-old-address"}
    assert code_of(await browser.request("/reset-password", body)) == (400, "INVALID_TOKEN")


@pytest.mark.parametrize("request_type", [None, "something-else"])
async def test_a_token_without_a_known_step_changes_nothing(request_type: str | None) -> None:
    app = App()
    browser = await signed_up(app)
    record = await app.adapter.find_one("user", [Where("email", EMAIL)])
    options = EmailVerification(send_verification_email=app._send)  # pyright: ignore[reportPrivateUsage]
    token = create_verification_token(
        SECRET,
        User.model_validate(record),
        options,
        update_to=NEW,
        request_type=request_type,
    )

    response = await browser.request("/verify-email", query={"token": token})

    assert code_of(response) == (401, "INVALID_TOKEN")
    assert (await browser.user())["email"] == EMAIL


@pytest.mark.parametrize(
    ("off", "new", "code"),
    [
        ("change_email", NEW, "CHANGE_EMAIL_DISABLED"),
        ("verification", NEW, "VERIFICATION_EMAIL_NOT_ENABLED"),
        ("", "ADA@example.com", "EMAIL_IS_THE_SAME"),
        ("", "not-an-address", "VALIDATION_ERROR"),
    ],
)
async def test_changes_that_are_refused(off: str, new: str, code: str) -> None:
    app = App(change_email=off != "change_email", verification=off != "verification")
    browser = await signed_up(app)

    assert code_of(await browser.change_email(new)) == (400, code)
    assert app.sent == []


async def test_a_foreign_callback_url_is_refused() -> None:
    app = App()
    browser = await signed_up(app)

    response = await browser.change_email(callbackURL="https://evil.example")

    assert response.status == 403
    assert app.sent == []


async def test_requests_to_change_are_limited() -> None:
    browser = await signed_up(App(rate_limit=True))

    statuses = [(await browser.change_email()).status for _ in range(4)]

    assert statuses == [200, 200, 200, 429]


async def test_the_links_expire() -> None:
    app = App()
    browser = await signed_up(app)
    user = await browser.user()
    past = datetime.now(UTC) - timedelta(seconds=1)
    claims = {
        "email": EMAIL,
        "userId": user["id"],
        "updateTo": NEW,
        "requestType": "change-email-verification",
        "exp": past,
    }
    token = jwt.encode(claims, SECRET, algorithm="HS256")  # pyright: ignore[reportUnknownMemberType]

    response = await browser.request("/verify-email", query={"token": token})

    assert code_of(response) == (401, "TOKEN_EXPIRED")
    assert (await browser.user())["email"] == EMAIL


async def test_an_old_approval_link_sends_nothing() -> None:
    app = App(confirm=True)
    browser = await signed_up(app, verified=True)
    await browser.change_email()
    await browser.change_email("ada@other.example.com")
    first, second = app.confirmations
    await browser.open(second.url)
    await browser.open(app.sent[0].url)

    stale = await browser.open(first.url)

    assert location_of(stale) == "/?error=INVALID_TOKEN"
    assert [message.user.email for message in app.sent] == ["ada@other.example.com"]


class ChangesMeanwhile(MemoryAdapter):
    """Gives the user another address just before the next transaction."""

    armed = False

    @asynccontextmanager
    async def transaction(self) -> AsyncGenerator[Operations]:
        if self.armed:
            self.armed = False
            await self.update_many("user", [], {"email": "else@example.com"})
        async with super().transaction() as operations:
            yield operations


async def test_an_address_changed_while_the_link_runs_is_kept() -> None:
    adapter = ChangesMeanwhile()
    app = App(adapter)
    browser = await signed_up(app)
    await browser.change_email()
    adapter.armed = True

    opened = await browser.open(app.sent[0].url)

    assert location_of(opened) == "/?error=INVALID_TOKEN"
    assert (await browser.user())["email"] == "else@example.com"
