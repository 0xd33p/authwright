import base64
import hashlib
import json
import logging
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from authwright import Admin, Auth, EmailPassword, RateLimitOptions, User
from authwright.adapter import Adapter, Where
from authwright.github import GitHub
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
EMAIL = "ada@example.com"
CLIENT_ID = "client-id"
CALLBACK = f"{ORIGIN}/api/auth/callback/github"
SESSION = "__Secure-better-auth.session_token"


class FakeGitHub:
    def __init__(self) -> None:
        self.user: Any = {
            "id": 4242,
            "login": "ada-l",
            "name": "Ada",
            "email": "public@example.com",
            "avatar_url": "https://example.com/ada.png",
        }
        self.emails: Any = [
            {"email": "public@example.com", "primary": False, "verified": True},
            {"email": EMAIL, "primary": True, "verified": True},
        ]
        self.token: dict[str, Any] = {"access_token": "access-1", "scope": "read:user,user:email"}
        self.status: dict[str, int] = {}
        self.requests: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        status = self.status.get(path, 200)
        if status == 302:
            return httpx.Response(302, headers={"location": "https://evil.example/"})
        answers = {
            "/login/oauth/access_token": self.token,
            "/user": self.user,
            "/user/emails": self.emails,
        }
        return httpx.Response(status, json=answers[path])


class App:
    def __init__(
        self, adapter: Adapter | None = None, *, admin: Admin | None = None, **options: Any
    ) -> None:
        self.adapter = adapter or MemoryAdapter()
        self.github = FakeGitHub()
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.github.handle))
        self.auth = Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=self.adapter,
            email_password=EmailPassword(),
            social_providers=[
                GitHub(
                    client_id=CLIENT_ID,
                    client_secret="client-secret",
                    http_client=client,
                    **options,
                )
            ],
            admin=admin,
            rate_limit=RateLimitOptions(enabled=False),
        )
        self.cookies: dict[str, str] = {}
        self.parameters: dict[str, str] = {}

    async def request(
        self,
        method: str,
        path: str,
        body: object = None,
        query: dict[str, str] | None = None,
    ) -> AuthResponse:
        headers = {"origin": ORIGIN} if method == "POST" else {}
        if self.cookies:
            headers["cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if body is not None:
            headers["content-type"] = "application/json"
        response = await self.auth.handle(
            AuthRequest(
                method,
                f"/api/auth{path}",
                headers=headers,
                query=query or {},
                body=b"" if body is None else json.dumps(body).encode(),
            )
        )
        for name, value in response.headers:
            if name == "set-cookie":
                cookie, _, attributes = value.partition(";")
                key, _, content = cookie.partition("=")
                if "Max-Age=0" in attributes:
                    self.cookies.pop(key, None)
                else:
                    self.cookies[key] = content
        return response

    async def sign_in(self, **body: Any) -> str:
        """Go to GitHub and come back. Return where the browser is sent."""
        response = await self.request("POST", "/sign-in/social", {"provider": "github"} | body)
        url = str(json.loads(response.body)["url"])
        self.parameters = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        response = await self.request(
            "GET",
            "/callback/github",
            query={"state": self.parameters["state"], "code": "the-code"},
        )
        return dict(response.headers)["location"]

    async def users(self) -> list[User]:
        return [User.model_validate(row) for row in await self.adapter.find_many("user", [])]

    async def assert_refused(self, location: str, code: str) -> None:
        assert location == f"/?error={code}"
        assert SESSION not in self.cookies
        assert await self.adapter.count("session") == 0


async def test_sign_up_then_sign_in(adapter: Adapter) -> None:
    app = App(adapter)
    assert await app.sign_in(newUserCallbackURL="/welcome") == "/welcome"

    [user] = await app.users()
    assert (user.name, user.email, user.email_verified) == ("Ada", EMAIL, True)
    assert user.image == "https://example.com/ada.png"
    [account] = await app.adapter.find_many("account", [])
    assert (account["provider_id"], account["account_id"]) == ("github", "4242")
    assert (account["access_token"], account["scope"]) == ("access-1", "read:user,user:email")

    token_request = app.github.requests[0]
    form = {k: v[0] for k, v in parse_qs(token_request.content.decode()).items()}
    assert form["client_secret"] == "client-secret" and form["redirect_uri"] == CALLBACK
    digest = hashlib.sha256(form["code_verifier"].encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    assert challenge == app.parameters["code_challenge"]
    assert app.parameters["scope"] == "read:user user:email"
    assert [r.headers.get("authorization") for r in app.github.requests[1:]] == [
        "Bearer access-1",
        "Bearer access-1",
    ]

    # The same number is the same user, whatever else changed at GitHub.
    app.cookies.clear()
    app.github.user = app.github.user | {"login": "new-name"}
    app.github.emails = [{"email": "other@example.com", "primary": True, "verified": True}]
    assert await app.sign_in() == "/"
    assert [item.id for item in await app.users()] == [user.id]


@pytest.mark.parametrize("verified", [False, None, "true", 1])
async def test_no_account_for_an_unverified_address(verified: object) -> None:
    app = App()
    app.github.emails = [
        {"email": "public@example.com", "primary": False, "verified": True},
        {"email": EMAIL, "primary": True, "verified": verified},
    ]
    await app.assert_refused(await app.sign_in(), "email_not_verified")
    assert await app.users() == []


async def test_an_unverified_address_is_not_linked() -> None:
    app = App()
    await app.adapter.create("user", User(name="Ada", email=EMAIL, email_verified=True).to_record())
    app.github.emails = [{"email": EMAIL, "primary": True, "verified": False}]
    await app.assert_refused(await app.sign_in(), "account_not_linked")
    assert await app.adapter.count("account") == 0


async def test_links_to_a_verified_user() -> None:
    app = App()
    user = User(name="Ada", email=EMAIL, email_verified=True)
    await app.adapter.create("user", user.to_record())
    assert await app.sign_in() == "/"
    [account] = await app.adapter.find_many("account", [])
    assert account["user_id"] == user.id


@pytest.mark.parametrize(
    "change",
    [
        {"emails": []},
        {"emails": [{"email": EMAIL, "primary": False, "verified": True}]},
        {"emails": {"message": "Resource not accessible"}},
        {"emails": ["text"]},
        {"user": {"login": "ada"}},
        {"user": {"id": "4242"}},
        {"user": {"id": True}},
        {"user": []},
        {"token": {"error": "bad_verification_code"}},
        {"token": {"error": "bad_verification_code", "access_token": "access-1"}},
        {"token": {}},
        {"status": {"/user": 500}},
        {"status": {"/user/emails": 403}},
        {"status": {"/user/emails": 302}},
        {"status": {"/login/oauth/access_token": 302}},
    ],
)
async def test_an_answer_that_proves_nothing(change: dict[str, Any]) -> None:
    app = App()
    for name, value in change.items():
        setattr(app.github, name, value)
    await app.assert_refused(await app.sign_in(), "unable_to_get_user_info")
    assert await app.users() == []
    assert all(
        request.url.host in ("github.com", "api.github.com") for request in app.github.requests
    )


async def test_the_name_falls_back_to_the_login() -> None:
    app = App()
    app.github.user = app.github.user | {"name": None}
    await app.sign_in()
    [user] = await app.users()
    assert user.name == "ada-l"


async def test_sign_up_can_be_turned_off() -> None:
    app = App(disable_sign_up=True)
    await app.assert_refused(await app.sign_in(), "signup_disabled")


async def test_a_banned_user_is_refused() -> None:
    app = App(admin=Admin())
    await app.sign_in()
    [user] = await app.users()
    assert (user.role, user.banned) == ("user", False)
    assert await app.auth.ban_user(user.id)
    app.cookies.clear()
    await app.assert_refused(await app.sign_in(), "banned")
    assert await app.adapter.count("session", [Where("user_id", user.id)]) == 0


async def test_secrets_stay_out_of_logs(caplog: pytest.LogCaptureFixture) -> None:
    app = App()
    app.github.status = {"/user": 401}
    with caplog.at_level(logging.DEBUG):
        await app.sign_in()
    assert "client-secret" not in caplog.text and "access-1" not in caplog.text


@pytest.mark.parametrize(("client_id", "secret"), [("", "x"), ("x", "")])
def test_needs_a_client(client_id: str, secret: str) -> None:
    with pytest.raises(ValueError):
        GitHub(client_id=client_id, client_secret=secret)
