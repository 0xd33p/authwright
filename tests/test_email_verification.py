import asyncio
import base64
import hashlib
import hmac
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from authwright import (
    Auth,
    EmailPassword,
    EmailVerification,
    RateLimitOptions,
    ScryptHasher,
    User,
    VerificationEmail,
)
from authwright.adapter import Adapter, Where
from authwright.fastapi import FastAPIAuth
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
ADA = {"name": "Ada", "email": "Ada@Example.com", "password": "password123"}
EMAIL = "ada@example.com"
CREDENTIALS = {"email": EMAIL, "password": "password123"}
COOKIE = "__Secure-better-auth.session_token"
# Signed by the JWT library that better-auth uses, for ada@example.com, until the year 2100.
UPSTREAM_TOKEN = (
    "eyJhbGciOiJIUzI1NiJ9."
    "eyJlbWFpbCI6ImFkYUBleGFtcGxlLmNvbSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjo0MTAyNDQ0ODAwfQ."
    "O5T9kTg0VaPt-W91uZ9aDMziXSceGQzkjpdtLjtwwo8"
)


class Outbox:
    def __init__(self) -> None:
        self.sent: list[VerificationEmail] = []
        self.fails = False

    async def __call__(self, message: VerificationEmail) -> None:
        if self.fails:
            raise RuntimeError("the mail server is down")
        self.sent.append(message)


class App:
    """Calls `Auth` and runs the background work, as an integration does."""

    def __init__(
        self,
        adapter: Adapter | None = None,
        *,
        outbox: Outbox | None = None,
        email_password: EmailPassword | None = None,
        configured: bool = True,
        **verification: Any,
    ) -> None:
        self.adapter = adapter or MemoryAdapter()
        self.outbox = outbox or Outbox()
        self.auth = Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=self.adapter,
            email_password=email_password or EmailPassword(),
            email_verification=EmailVerification(
                send_verification_email=self.outbox, **verification
            )
            if configured
            else None,
            rate_limit=RateLimitOptions(enabled=False),
        )

    async def request(
        self,
        method: str,
        path: str,
        body: object = None,
        *,
        query: dict[str, str] | None = None,
        cookie: str = "",
        run_background: bool = True,
    ) -> AuthResponse:
        headers = {"content-type": "application/json", "origin": ORIGIN, "cookie": cookie}
        response = await self.auth.handle(
            AuthRequest(
                method,
                f"/api/auth{path}",
                headers=headers,
                query=query or {},
                body=b"" if body is None else json.dumps(body).encode(),
            )
        )
        if run_background:
            await response.run_background()
        return response

    async def sign_up(self, **extra: object) -> AuthResponse:
        return await self.request("POST", "/sign-up/email", {**ADA, **extra})

    async def sign_in(self, wrong: str = "", **extra: object) -> AuthResponse:
        body = {**CREDENTIALS, **({"password": wrong} if wrong else {}), **extra}
        return await self.request("POST", "/sign-in/email", body)

    async def ask(self, email: str = EMAIL, **options: Any) -> AuthResponse:
        return await self.request("POST", "/send-verification-email", {"email": email}, **options)

    async def verify(self, token: str, cookie: str = "", **query: str) -> AuthResponse:
        query = {"token": token, **query}
        return await self.request("GET", "/verify-email", query=query, cookie=cookie)

    async def verified(self) -> bool:
        record = await self.adapter.find_one("user", [Where("email", EMAIL)])
        assert record is not None
        return bool(record["email_verified"])


def body_of(response: AuthResponse) -> Any:
    return json.loads(response.body)


def cookie_of(response: AuthResponse) -> str:
    cookies = [value for name, value in response.headers if name == "set-cookie"]
    return cookies[0].partition(";")[0] if cookies else ""


def location_of(response: AuthResponse) -> str:
    return dict(response.headers)["location"]


def token_for(email: str = EMAIL, secret: str = SECRET, **claims: object) -> str:
    expires_at = datetime.now(UTC) + timedelta(hours=1)
    return encode({"email": email, "exp": expires_at, **claims}, secret)


def encode(claims: dict[str, object], secret: str = SECRET) -> str:
    return jwt.encode(claims, secret, algorithm="HS256")  # pyright: ignore[reportUnknownMemberType]


def decode(token: str) -> dict[str, Any]:
    return jwt.decode(token, SECRET, algorithms=["HS256"])  # pyright: ignore[reportUnknownMemberType]


async def test_sign_up_does_not_send_unless_asked() -> None:
    app = App()

    response = await app.sign_up()

    assert body_of(response)["token"]
    assert app.outbox.sent == []


async def test_sign_up_sends_a_link_after_the_response(adapter: Adapter) -> None:
    app = App(adapter, send_on_sign_up=True)

    response = await app.request(
        "POST", "/sign-up/email", {**ADA, "callbackURL": "/welcome?a=1&b=2"}, run_background=False
    )
    assert app.outbox.sent == []
    await response.run_background()

    [message] = app.outbox.sent
    assert message.user.email == EMAIL
    link = urlsplit(message.url)
    assert f"{link.scheme}://{link.netloc}{link.path}" == f"{ORIGIN}/api/auth/verify-email"
    assert parse_qs(link.query) == {"token": [message.token], "callbackURL": ["/welcome?a=1&b=2"]}
    claims = decode(message.token)
    assert (claims["email"], claims["userId"]) == (EMAIL, message.user.id)
    assert claims["exp"] - claims["iat"] == 3600


async def test_the_link_returns_to_the_root_by_default() -> None:
    app = App(send_on_sign_up=True, expires_in=timedelta(minutes=5))

    await app.sign_up()

    assert app.outbox.sent[0].url.endswith("&callbackURL=%2F")
    claims = decode(app.outbox.sent[0].token)
    assert claims["exp"] - claims["iat"] == 300


async def test_an_email_that_cannot_be_sent_does_not_stop_sign_up(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = App(send_on_sign_up=True)
    app.outbox.fails = True

    with caplog.at_level(logging.ERROR, "authwright.http"):
        response = await app.sign_up()

    assert response.status == 200
    assert len(caplog.records) == 1


@pytest.mark.parametrize("path", ["/send-verification-email", "/verify-email"])
async def test_verification_has_to_be_configured(path: str) -> None:
    app = App(configured=False)
    if path == "/verify-email":
        # The token is still checked, so that links sent earlier keep working.
        assert (await app.verify("nonsense")).status == 401
        return

    response = await app.ask()

    assert (response.status, body_of(response)["code"]) == (400, "VERIFICATION_EMAIL_NOT_ENABLED")


async def test_asking_answers_the_same_for_every_address(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_up()

    unknown = await app.ask("nobody@example.com")
    unverified = await app.ask("ADA@example.com", run_background=False)
    assert app.outbox.sent == []  # Nothing is sent while the caller waits.
    await unverified.run_background()
    await app.verify(app.outbox.sent[0].token)
    verified = await app.ask()

    answers = {(item.status, item.body) for item in (unknown, unverified, verified)}
    assert answers == {(200, b'{"status":true}')}
    assert [message.user.email for message in app.outbox.sent] == [EMAIL]


async def test_a_signed_out_caller_does_not_see_send_errors() -> None:
    app = App()
    await app.sign_up()
    app.outbox.fails = True

    assert (await app.ask()).status == 200


async def test_a_signed_in_user_can_ask_again() -> None:
    app = App()
    cookie = cookie_of(await app.sign_up())

    response = await app.ask(cookie=cookie, run_background=False)

    assert response.status == 200
    assert len(app.outbox.sent) == 1  # Sent before the answer, so that failures show.


async def test_a_signed_in_user_sees_send_errors() -> None:
    app = App()
    cookie = cookie_of(await app.sign_up())
    app.outbox.fails = True

    assert (await app.ask(cookie=cookie)).status == 500


async def test_a_signed_in_user_cannot_send_to_others() -> None:
    app = App()
    cookie = cookie_of(await app.sign_up())

    response = await app.ask("eve@example.com", cookie=cookie)

    assert (response.status, body_of(response)["code"]) == (400, "EMAIL_MISMATCH")
    assert app.outbox.sent == []


async def test_a_verified_user_cannot_ask_again() -> None:
    app = App()
    cookie = cookie_of(await app.sign_up())
    await app.verify(token_for())

    response = await app.ask(cookie=cookie)

    assert (response.status, body_of(response)["code"]) == (400, "EMAIL_ALREADY_VERIFIED")


async def test_following_the_link_verifies_the_address(adapter: Adapter) -> None:
    app = App(adapter, send_on_sign_up=True)
    await app.sign_up()

    response = await app.verify(app.outbox.sent[0].token)

    assert (response.status, body_of(response)) == (200, {"status": True, "user": None})
    assert cookie_of(response) == ""
    assert await app.verified()


async def test_an_upstream_token_is_accepted() -> None:
    app = App()
    await app.sign_up()

    assert (await app.verify(UPSTREAM_TOKEN)).status == 200
    assert await app.verified()


@pytest.mark.parametrize(
    ("callback_url", "location"),
    [
        ("/welcome", "/welcome"),
        ("https://api.example.com/a?b=1#c", "https://api.example.com/a?b=1#c"),
    ],
)
async def test_the_link_can_redirect(callback_url: str, location: str) -> None:
    app = App()
    await app.sign_up()

    for _ in range(2):  # The second time, the address is verified already.
        response = await app.verify(token_for(), callbackURL=callback_url)
        assert (response.status, location_of(response)) == (302, location)


def _made_by_hand(algorithm: str, claims: dict[str, object]) -> str:
    """A token that the library would not make: another algorithm, or none at all."""

    def part(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    header = part(json.dumps({"alg": algorithm}).encode())
    signed = f"{header}.{part(json.dumps(claims).encode())}"
    if algorithm == "none":
        return f"{signed}."
    return f"{signed}.{part(hmac.digest(SECRET.encode(), signed.encode(), hashlib.sha512))}"


@pytest.mark.parametrize(
    "token",
    [
        "",
        "nonsense",
        _made_by_hand("none", {"email": EMAIL, "exp": 4102444800}),
        token_for(secret="another-secret-that-is-long-enough-too"),
        token_for()[:-2],
        encode({"email": EMAIL}),  # Never expires.
        _made_by_hand("HS512", {"email": EMAIL, "exp": 4102444800}),
        token_for(updateTo="eve@example.com"),
        token_for(userId="someone-else"),
        token_for(userId=5),
        encode({"exp": 4102444800}),
    ],
)
async def test_other_tokens_are_refused(token: str) -> None:
    app = App()
    await app.sign_up()

    response = await app.verify(token)

    assert (response.status, body_of(response)["code"]) == (401, "INVALID_TOKEN")
    assert not await app.verified()


@pytest.mark.parametrize(
    ("token", "code"),
    [
        (token_for(exp=datetime.now(UTC) - timedelta(seconds=1)), "TOKEN_EXPIRED"),
        ("nonsense", "INVALID_TOKEN"),
        (token_for("nobody@example.com"), "USER_NOT_FOUND"),
    ],
)
async def test_errors_go_to_the_callback(token: str, code: str) -> None:
    app = App()
    await app.sign_up()

    plain = await app.verify(token)
    redirected = await app.verify(token, callbackURL="/welcome?from=mail")

    assert (plain.status, body_of(plain)["code"]) == (401, code)
    assert location_of(redirected) == f"/welcome?from=mail&error={code}"
    assert not await app.verified()


@pytest.mark.parametrize("callback_url", ["https://evil.example", "//evil.example", "/\\evil"])
async def test_the_link_cannot_redirect_elsewhere(callback_url: str) -> None:
    app = App()
    await app.sign_up()

    response = await app.verify(token_for(), callbackURL=callback_url)

    assert (response.status, body_of(response)["code"]) == (403, "INVALID_CALLBACK_URL")
    assert not await app.verified()


async def test_the_link_does_not_sign_in_by_default() -> None:
    app = App()
    await app.sign_up()

    assert cookie_of(await app.verify(token_for())) == ""
    assert await app.adapter.count("session") == 1


async def test_the_link_can_sign_in_once(adapter: Adapter) -> None:
    app = App(adapter, auto_sign_in_after_verification=True)
    await app.sign_up()

    first = await app.verify(token_for(), callbackURL="/welcome")
    second = await app.verify(token_for())

    assert cookie_of(first).startswith(f"{COOKIE}=")
    assert cookie_of(second) == ""
    assert await adapter.count("session") == 2


async def test_a_signed_in_user_keeps_the_session() -> None:
    app = App(auto_sign_in_after_verification=True)
    cookie = cookie_of(await app.sign_up())

    response = await app.verify(token_for(), cookie=cookie)

    assert cookie_of(response) == ""
    assert await app.adapter.count("session") == 1


async def test_the_application_is_told_once(adapter: Adapter) -> None:
    told: list[User] = []

    async def after(user: User) -> None:
        told.append(user)

    app = App(adapter, after_email_verification=after, auto_sign_in_after_verification=True)
    await app.sign_up()

    responses = await asyncio.gather(*(app.verify(token_for()) for _ in range(5)))

    assert [response.status for response in responses] == [200] * 5
    assert [user.email_verified for user in told] == [True]
    assert sum(bool(cookie_of(response)) for response in responses) == 1


REQUIRED = EmailPassword(require_email_verification=True)


async def test_required_verification_signs_nobody_in(adapter: Adapter) -> None:
    app = App(adapter, email_password=REQUIRED)

    response = await app.sign_up()

    assert response.status == 200
    assert body_of(response)["token"] is None
    assert cookie_of(response) == ""
    assert await adapter.count("session") == 0
    assert len(app.outbox.sent) == 1  # Sent without `send_on_sign_up`.


async def test_sending_on_sign_up_can_be_turned_off() -> None:
    app = App(email_password=REQUIRED, send_on_sign_up=False)

    await app.sign_up()

    assert app.outbox.sent == []


async def test_sign_up_does_not_reveal_that_an_address_is_taken(adapter: Adapter) -> None:
    told: list[User] = []

    async def tell(user: User) -> None:
        told.append(user)

    options = EmailPassword(require_email_verification=True, on_existing_user_sign_up=tell)
    app = App(adapter, email_password=options)
    first = await app.sign_up()
    second = await app.sign_up(name="Eve", password="another-password")

    assert (first.status, second.status) == (200, 200)
    new, repeated = body_of(first)["user"], body_of(second)["user"]
    assert list(new) == list(repeated)
    assert (repeated["email"], repeated["name"], repeated["emailVerified"]) == (EMAIL, "Eve", False)
    assert repeated["id"] != new["id"]
    assert [user.name for user in told] == ["Ada"]
    assert len(app.outbox.sent) == 1
    assert (await adapter.count("user"), await adapter.count("account")) == (1, 1)


async def test_a_taken_address_takes_as_long_as_a_free_one() -> None:
    class CountingHasher(ScryptHasher):
        calls = 0

        async def hash(self, password: str) -> str:
            CountingHasher.calls += 1
            return await super().hash(password)

    options = EmailPassword(require_email_verification=True, hasher=CountingHasher())
    app = App(email_password=options)

    await app.sign_up()
    await app.sign_up()

    assert CountingHasher.calls == 2


async def test_simultaneous_sign_ups_all_look_the_same(adapter: Adapter) -> None:
    app = App(adapter, email_password=REQUIRED)

    responses = await asyncio.gather(*(app.sign_up() for _ in range(5)))

    assert [response.status for response in responses] == [200] * 5
    assert await adapter.count("user") == 1


async def test_sign_in_waits_for_verification(adapter: Adapter) -> None:
    app = App(adapter, email_password=REQUIRED)
    await app.sign_up()

    refused = await app.sign_in()
    wrong = await app.sign_in("wrong-password")

    assert (refused.status, body_of(refused)["code"]) == (403, "EMAIL_NOT_VERIFIED")
    assert (wrong.status, body_of(wrong)["code"]) == (401, "INVALID_EMAIL_OR_PASSWORD")
    assert cookie_of(refused) == ""
    assert await adapter.count("session") == 0
    assert len(app.outbox.sent) == 1

    await app.verify(app.outbox.sent[0].token)

    assert (await app.sign_in()).status == 200


async def test_sign_in_can_send_the_link_again() -> None:
    app = App(email_password=REQUIRED, send_on_sign_in=True)
    await app.sign_up()

    await app.sign_in("wrong-password")
    assert len(app.outbox.sent) == 1
    response = await app.sign_in(callbackURL="/welcome")

    assert response.status == 403
    assert app.outbox.sent[1].url.endswith("&callbackURL=%2Fwelcome")


async def test_email_is_sent_through_fastapi() -> None:
    app = App(send_on_sign_up=True)
    web = FastAPI()
    web.include_router(FastAPIAuth(app.auth).router)

    async with AsyncClient(transport=ASGITransport(web), base_url=ORIGIN) as client:
        await client.post("/api/auth/sign-up/email", json=ADA)
        link = urlsplit(app.outbox.sent[0].url)
        response = await client.get(f"{link.path}?{link.query}")

    assert (response.status_code, response.headers["location"]) == (302, "/")
    assert await app.verified()


def test_tokens_must_live_for_a_while() -> None:
    with pytest.raises(ValueError):
        EmailVerification(send_verification_email=Outbox(), expires_in=timedelta(0))
