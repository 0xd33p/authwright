"""Links that change an address can be ended before they expire."""

import json
from collections.abc import Mapping
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import jwt
import pytest

from authwright import (
    Auth,
    ChangeEmail,
    ChangeEmailConfirmation,
    DeleteUser,
    EmailPassword,
    EmailVerification,
    PasswordResetEmail,
    RateLimitOptions,
    VerificationEmail,
)
from authwright.adapter import Adapter, Where
from authwright.email_change_links import consume_email_change_link, create_email_change_link
from authwright.http import AuthRequest, AuthResponse

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
OWNER = "owner@example.com"
OTHER = "other@example.com"


class App:
    def __init__(
        self, adapter: Adapter, *, confirm: bool = False, revoke_on_reset: bool = False
    ) -> None:
        self.adapter = adapter
        self.verification: list[VerificationEmail] = []
        self.confirmations: list[ChangeEmailConfirmation] = []
        self.resets: list[PasswordResetEmail] = []

        async def send_verification(message: VerificationEmail) -> None:
            self.verification.append(message)

        async def send_confirmation(message: ChangeEmailConfirmation) -> None:
            self.confirmations.append(message)

        async def send_reset(message: PasswordResetEmail) -> None:
            self.resets.append(message)

        self.auth = Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=adapter,
            email_password=EmailPassword(
                send_reset_password=send_reset, revoke_sessions_on_password_reset=revoke_on_reset
            ),
            email_verification=EmailVerification(send_verification_email=send_verification),
            change_email=ChangeEmail(send_confirmation=send_confirmation if confirm else None),
            delete_user=DeleteUser(),
            rate_limit=RateLimitOptions(enabled=False),
        )

    async def call(
        self,
        method: str,
        path: str,
        body: object = None,
        *,
        cookie: str = "",
        query: Mapping[str, str] | None = None,
    ) -> AuthResponse:
        headers = {"content-type": "application/json", "origin": ORIGIN}
        if cookie:
            headers["cookie"] = cookie
        content = b"" if body is None else json.dumps(body).encode()
        request = AuthRequest(method, f"/api/auth{path}", headers, query or {}, content)
        response = await self.auth.handle(request)
        await response.run_background()
        return response

    async def post(self, path: str, body: object = None, *, cookie: str = "") -> AuthResponse:
        response = await self.call("POST", path, {} if body is None else body, cookie=cookie)
        assert response.status == 200, (path, response.body)
        return response

    async def sign_up(self) -> str:
        body = {"name": "Owner", "email": OWNER, "password": "password123"}
        return _cookie(await self.post("/sign-up/email", body))

    async def open(self, url: str) -> AuthResponse:
        parts = urlsplit(url)
        path = parts.path.removeprefix("/api/auth")
        return await self.call("GET", path, query=dict(parse_qsl(parts.query)))

    async def email(self) -> object:
        row = await self.adapter.find_one("user", [])
        assert row is not None
        return row["email"]


def _cookie(response: AuthResponse) -> str:
    return next(value for name, value in response.headers if name == "set-cookie").split(";")[0]


def _refused(response: AuthResponse) -> bool:
    location = dict(response.headers).get("location", "")
    return response.status == 302 and "error=INVALID_TOKEN" in location


async def reset_password(app: App, cookie: str) -> None:
    await app.post("/request-password-reset", {"email": OWNER})
    token = app.resets[-1].token
    await app.post("/reset-password", {"token": token, "newPassword": "a-new-password"})


async def change_password(app: App, cookie: str) -> None:
    body = {"currentPassword": "password123", "newPassword": "a-new-password"}
    await app.post("/change-password", body, cookie=cookie)


async def change_password_and_sign_out_others(app: App, cookie: str) -> None:
    body = {
        "currentPassword": "password123",
        "newPassword": "a-new-password",
        "revokeOtherSessions": True,
    }
    await app.post("/change-password", body, cookie=cookie)


async def revoke_sessions(app: App, cookie: str) -> None:
    await app.post("/revoke-sessions", cookie=cookie)


async def revoke_other_sessions(app: App, cookie: str) -> None:
    await app.post("/revoke-other-sessions", cookie=cookie)


async def revoke_one_session(app: App, cookie: str) -> None:
    token = cookie.split("=", 1)[1].split(".")[0]
    await app.post("/revoke-session", {"token": token}, cookie=cookie)


ENDING_ACTIONS: list[Any] = [
    reset_password,
    change_password,
    change_password_and_sign_out_others,
    revoke_sessions,
    revoke_other_sessions,
    revoke_one_session,
]


@pytest.mark.parametrize("revoke_on_reset", [False, True])
@pytest.mark.parametrize("end_links", ENDING_ACTIONS)
async def test_these_actions_end_earlier_links(
    end_links: Any, revoke_on_reset: bool, adapter: Adapter
) -> None:
    app = App(adapter, revoke_on_reset=revoke_on_reset)
    cookie = await app.sign_up()
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)
    link = app.verification[-1].url

    await end_links(app, cookie)

    assert _refused(await app.open(link))
    assert await app.email() == OWNER


async def _verify_owner(app: App) -> None:
    await app.adapter.update("user", [Where("email", OWNER)], {"email_verified": True})


@pytest.mark.parametrize("end_links", [reset_password, revoke_sessions])
async def test_these_actions_end_the_link_sent_after_confirmation(
    end_links: Any, adapter: Adapter
) -> None:
    app = App(adapter, confirm=True)
    cookie = await app.sign_up()
    await _verify_owner(app)
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)
    await app.open(app.confirmations[-1].url)
    link = app.verification[-1].url

    await end_links(app, cookie)

    assert _refused(await app.open(link))
    assert await app.email() == OWNER


async def test_a_password_reset_ends_an_unopened_confirmation(adapter: Adapter) -> None:
    app = App(adapter, confirm=True)
    cookie = await app.sign_up()
    await _verify_owner(app)
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)

    await reset_password(app, cookie)

    assert _refused(await app.open(app.confirmations[-1].url))
    assert app.verification == []


async def test_a_confirmation_works_once(adapter: Adapter) -> None:
    app = App(adapter, confirm=True)
    cookie = await app.sign_up()
    await _verify_owner(app)
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)
    confirmation = app.confirmations[-1].url
    await app.open(confirmation)

    assert _refused(await app.open(confirmation))
    assert len(app.verification) == 1


@pytest.mark.parametrize("confirm", [False, True])
async def test_the_change_still_works_after_signing_out(confirm: bool, adapter: Adapter) -> None:
    app = App(adapter, confirm=confirm)
    cookie = await app.sign_up()
    if confirm:
        await _verify_owner(app)
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)
    await app.post("/sign-out", cookie=cookie)
    if confirm:
        await app.open(app.confirmations[-1].url)

    await app.open(app.verification[-1].url)

    assert await app.email() == OTHER
    assert await adapter.count("verification") == 0


async def test_a_link_asked_for_after_a_reset_works(adapter: Adapter) -> None:
    app = App(adapter)
    cookie = await app.sign_up()
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)
    await reset_password(app, cookie)
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)

    await app.open(app.verification[-1].url)

    assert await app.email() == OTHER


async def test_two_pending_links_and_only_one_can_be_used(adapter: Adapter) -> None:
    app = App(adapter)
    cookie = await app.sign_up()
    await app.post("/change-email", {"newEmail": "first@example.com"}, cookie=cookie)
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)

    await app.open(app.verification[0].url)

    assert await app.email() == "first@example.com"
    assert _refused(await app.open(app.verification[1].url))


async def test_a_link_without_an_identifier_is_refused(adapter: Adapter) -> None:
    app = App(adapter)
    cookie = await app.sign_up()
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)
    claims = jwt.decode(app.verification[-1].token, SECRET, algorithms=["HS256"])  # pyright: ignore[reportUnknownMemberType]
    claims.pop("jti", None)
    forged = jwt.encode(claims, SECRET, algorithm="HS256")  # pyright: ignore[reportUnknownMemberType]

    response = await app.call(
        "GET", "/verify-email", query={"token": forged, "callbackURL": "/done"}
    )

    assert _refused(response)
    assert await app.email() == OWNER


async def test_deleting_the_account_removes_pending_links(adapter: Adapter) -> None:
    app = App(adapter)
    cookie = await app.sign_up()
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)

    await app.post("/delete-user", {"password": "password123"}, cookie=cookie)

    assert await adapter.count("verification") == 0


async def test_a_change_ends_other_links_even_if_the_address_returns(adapter: Adapter) -> None:
    app = App(adapter)
    cookie = await app.sign_up()
    await app.post("/change-email", {"newEmail": OTHER}, cookie=cookie)
    old_link = app.verification[-1].url
    await app.post("/change-email", {"newEmail": "second@example.com"}, cookie=cookie)
    await app.open(app.verification[-1].url)
    await app.post("/change-email", {"newEmail": OWNER}, cookie=cookie)
    await app.open(app.verification[-1].url)

    assert await app.email() == OWNER
    assert _refused(await app.open(old_link))
    assert await app.email() == OWNER


async def test_an_expired_record_cannot_be_used(adapter: Adapter) -> None:
    link_id = await create_email_change_link(adapter, "user", timedelta(seconds=-1))

    assert not await consume_email_change_link(adapter, "user", link_id)
