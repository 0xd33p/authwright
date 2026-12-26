import base64
import hashlib
import json
import logging
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from authwright import Admin, Auth, EmailPassword, RateLimitOptions, User
from authwright.adapter import Adapter, Where
from authwright.google import Google
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
APP = "https://app.example.com"
EMAIL = "ada@example.com"
CLIENT_ID = "client-id.apps.googleusercontent.com"
CALLBACK = f"{ORIGIN}/api/auth/callback/google"
STATE_COOKIE = "__Secure-better-auth.state"
SESSION_COOKIE = "__Secure-better-auth.session_token"

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeGoogle:
    """Answers as Google's token and key endpoints."""

    def __init__(self) -> None:
        self.claims: dict[str, Any] = {}
        self.signing_key: Any = KEY
        self.algorithm = "RS256"
        self.key_id = "key-1"
        self.nonce = ""
        self.token_status = 200
        self.token_answer: dict[str, Any] = {}
        self.token_requests: list[dict[str, str]] = []
        self.key_requests = 0

    def id_token(self) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": "https://accounts.google.com",
            "aud": CLIENT_ID,
            "sub": "google-user-1",
            "email": EMAIL,
            "email_verified": True,
            "name": "Ada",
            "picture": "https://example.com/ada.png",
            "nonce": self.nonce,
            "iat": now,
            "exp": now + 3600,
        }
        claims |= self.claims
        claims = {name: value for name, value in claims.items() if value is not None}
        return jwt.encode(
            claims, self.signing_key, algorithm=self.algorithm, headers={"kid": self.key_id}
        )

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth2/v3/certs":
            self.key_requests += 1
            key = json.loads(RSAAlgorithm.to_jwk(KEY.public_key()))
            return httpx.Response(200, json={"keys": [key | {"kid": "key-1", "alg": "RS256"}]})
        assert str(request.url) == "https://oauth2.googleapis.com/token"
        self.token_requests.append(
            {name: values[0] for name, values in parse_qs(request.content.decode()).items()}
        )
        answer: dict[str, Any] = {
            "access_token": "access-1",
            "refresh_token": "refresh-1",
            "expires_in": 3599,
            "scope": "openid email profile",
            "id_token": self.id_token(),
        }
        return httpx.Response(self.token_status, json=answer | self.token_answer)


class App:
    def __init__(
        self,
        adapter: Adapter | None = None,
        *,
        rate_limit: RateLimitOptions | None = None,
        admin: Admin | None = None,
        **google: Any,
    ) -> None:
        self.adapter = adapter or MemoryAdapter()
        self.google = FakeGoogle()
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.google.handle))
        self.provider = Google(
            client_id=CLIENT_ID, client_secret="client-secret", http_client=client, **google
        )
        self.auth = Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=self.adapter,
            email_password=EmailPassword(),
            social_providers=[self.provider],
            trusted_origins=[APP],
            admin=admin,
            rate_limit=rate_limit or RateLimitOptions(enabled=False),
        )
        self.cookies: dict[str, str] = {}

    async def request(
        self,
        method: str,
        path: str,
        body: object = None,
        *,
        query: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> AuthResponse:
        sent = {"origin": APP} if method == "POST" else {}
        if self.cookies:
            sent["cookie"] = "; ".join(f"{name}={value}" for name, value in self.cookies.items())
        if body is not None:
            sent["content-type"] = "application/json"
        response = await self.auth.handle(
            AuthRequest(
                method,
                f"/api/auth{path}",
                headers=sent | (headers or {}),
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

    async def start(self, **body: Any) -> dict[str, str]:
        """Ask to sign in, and return the parameters of the address at Google."""
        response = await self.request("POST", "/sign-in/social", {"provider": "google"} | body)
        assert response.status == 200, response.body
        url = str(json.loads(response.body)["url"])
        parameters = {name: values[0] for name, values in parse_qs(urlsplit(url).query).items()}
        self.google.nonce = parameters["nonce"]
        return parameters

    async def finish(self, state: str, **query: str) -> str:
        """Come back from Google, and return where the browser is sent."""
        response = await self.request(
            "GET",
            "/callback/google",
            query={"state": state, "code": "the-code"} | query,
            # As a browser sends it when another site sends the user here.
            headers={"sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate"},
        )
        assert response.status == 302, response.body
        assert ("cache-control", "no-store") in response.headers
        return dict(response.headers)["location"]

    async def sign_in(self, **body: Any) -> str:
        return await self.finish((await self.start(**body))["state"])

    async def users(self) -> list[User]:
        return [User.model_validate(item) for item in await self.adapter.find_many("user")]

    async def accounts(self) -> list[dict[str, object]]:
        return await self.adapter.find_many("account")

    @property
    def signed_in(self) -> bool:
        return SESSION_COOKIE in self.cookies

    async def assert_refused(self, location: str, code: str, *, users: int = 0) -> None:
        assert location == f"/?error={code}"
        assert not self.signed_in
        assert len(await self.users()) == users
        assert await self.adapter.find_many("session") == []


async def add_user(app: App, *, verified: bool) -> str:
    response = await app.request(
        "POST", "/sign-up/email", {"name": "Ada", "email": EMAIL, "password": "password123"}
    )
    assert response.status == 200
    user_id = json.loads(response.body)["user"]["id"]
    if verified:
        await app.adapter.update("user", [Where("id", user_id)], {"email_verified": True})
    await app.adapter.delete_many("session", [])
    app.cookies.clear()
    return user_id


async def test_the_address_at_google() -> None:
    app = App()
    response = await app.request("POST", "/sign-in/social", {"provider": "google"})
    answer = json.loads(response.body)
    url = urlsplit(str(answer["url"]))
    parameters = {name: values[0] for name, values in parse_qs(url.query).items()}

    assert answer["redirect"] is True
    assert dict(response.headers)["location"] == answer["url"]
    assert f"{url.scheme}://{url.netloc}{url.path}" == (
        "https://accounts.google.com/o/oauth2/v2/auth"
    )
    assert parameters["client_id"] == CLIENT_ID
    assert parameters["redirect_uri"] == CALLBACK
    assert parameters["response_type"] == "code"
    assert parameters["scope"] == "email profile openid"
    assert parameters["code_challenge_method"] == "S256"
    assert "client-secret" not in answer["url"]
    cookie = next(value for name, value in response.headers if name == "set-cookie")
    assert cookie.startswith(f"{STATE_COOKIE}={parameters['state']}.")
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Lax" in cookie
    assert "Max-Age=300" in cookie


async def test_options_reach_the_address() -> None:
    app = App(scopes=["a"], prompt="select_account", access_type="offline", hosted_domain="x.com")
    parameters = await app.start(scopes=["b", "email"], loginHint=EMAIL, disableRedirect=True)

    assert parameters["scope"] == "email profile openid a b"
    assert parameters["prompt"] == "select_account"
    assert parameters["access_type"] == "offline"
    assert parameters["hd"] == "x.com"
    assert parameters["login_hint"] == EMAIL


async def test_no_redirect_when_the_client_asks() -> None:
    app = App()
    body = {"provider": "google", "disableRedirect": True}
    response = await app.request("POST", "/sign-in/social", body)

    assert json.loads(response.body)["redirect"] is False
    assert "location" not in dict(response.headers)


async def test_sign_up_then_sign_in(adapter: Adapter) -> None:
    app = App(adapter)
    parameters = await app.start(callbackURL=f"{APP}/home", newUserCallbackURL=f"{APP}/welcome")
    assert await app.finish(parameters["state"]) == f"{APP}/welcome"

    assert app.signed_in and STATE_COOKIE not in app.cookies
    [user] = await app.users()
    assert (user.name, user.email, user.email_verified) == ("Ada", EMAIL, True)
    assert user.image == "https://example.com/ada.png"
    [account] = await app.accounts()
    assert (account["provider_id"], account["account_id"]) == ("google", "google-user-1")
    assert account["user_id"] == user.id
    assert (account["access_token"], account["refresh_token"]) == ("access-1", "refresh-1")
    assert account["scope"] == "openid,email,profile"
    assert account["password"] is None
    expires_at = account["access_token_expires_at"]
    assert isinstance(expires_at, datetime)
    assert timedelta(minutes=58) < expires_at - datetime.now(UTC) < timedelta(hours=1)

    # The code went with the secret and the verifier that matches the challenge.
    [request] = app.google.token_requests
    assert request["code"] == "the-code"
    assert request["client_secret"] == "client-secret"
    assert request["redirect_uri"] == CALLBACK
    assert request["grant_type"] == "authorization_code"
    digest = hashlib.sha256(request["code_verifier"].encode()).digest()
    assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == parameters["code_challenge"]

    # The same account at Google is the same user, even with another address there.
    app.cookies.clear()
    app.google.claims = {"email": "new@example.com"}
    app.google.token_answer = {"access_token": "access-2", "refresh_token": None}
    assert await app.sign_in(callbackURL="/home", newUserCallbackURL="/welcome") == "/home"
    assert app.signed_in
    assert [item.id for item in await app.users()] == [user.id]
    [account] = await app.accounts()
    assert (account["access_token"], account["refresh_token"]) == ("access-2", "refresh-1")


async def test_links_to_a_verified_user(adapter: Adapter) -> None:
    app = App(adapter)
    user_id = await add_user(app, verified=True)
    app.google.claims = {"email": "Ada@Example.com"}

    assert await app.sign_in(newUserCallbackURL="/welcome") == "/"

    assert app.signed_in
    assert [item.id for item in await app.users()] == [user_id]
    assert sorted(str(item["provider_id"]) for item in await app.accounts()) == [
        "credential",
        "google",
    ]


@pytest.mark.parametrize(("local", "at_google"), [(False, True), (True, False), (False, False)])
async def test_does_not_link_without_proof_from_both(local: bool, at_google: bool) -> None:
    app = App()
    await add_user(app, verified=local)
    app.google.claims = {"email_verified": at_google}

    await app.assert_refused(await app.sign_in(), "account_not_linked", users=1)
    assert [item["provider_id"] for item in await app.accounts()] == ["credential"]
    [user] = await app.users()
    assert user.email_verified is local


@pytest.mark.parametrize("verified", [False, "false", None, 1])
async def test_no_account_for_an_unverified_address(verified: object) -> None:
    app = App()
    app.google.claims = {"email_verified": verified}
    await app.assert_refused(await app.sign_in(), "email_not_verified")


async def test_sign_up_can_be_turned_off() -> None:
    app = App(disable_sign_up=True)
    await app.assert_refused(await app.sign_in(), "signup_disabled")

    # Users who already exist can still sign in.
    await add_user(app, verified=True)
    assert await app.sign_in() == "/"
    assert app.signed_in


async def test_state_works_once() -> None:
    app = App()
    state = (await app.start())["state"]
    cookie = app.cookies[STATE_COOKIE]
    await app.finish(state)
    app.cookies = {STATE_COOKIE: cookie}
    await app.adapter.delete_many("session", [])

    await app.assert_refused(await app.finish(state), "state_mismatch", users=1)
    assert len(app.google.token_requests) == 1


async def test_state_is_tied_to_the_browser() -> None:
    victim, attacker = App(), App()
    attacker.auth, attacker.adapter, attacker.google = victim.auth, victim.adapter, victim.google
    state = (await attacker.start())["state"]

    # No cookie, then the cookie of the victim's own flow.
    await victim.assert_refused(await victim.finish(state), "state_mismatch")
    await victim.start()
    await victim.assert_refused(await victim.finish(state), "state_mismatch")
    assert victim.google.token_requests == []
    # Neither attempt used up the flow of the browser that started it.
    attacker.google.nonce = str(
        json.loads(str((await victim.adapter.find_many("verification"))[0]["value"]))["nonce"]
    )
    assert await attacker.finish(state) == "/"


@pytest.mark.parametrize("cookie", ["", "wrong", "STATE.wrongsignature"])
async def test_state_cookie_must_be_signed(cookie: str) -> None:
    app = App()
    state = (await app.start())["state"]
    app.cookies = {STATE_COOKIE: cookie.replace("STATE", state)}
    await app.assert_refused(await app.finish(state), "state_mismatch")


async def test_state_expires() -> None:
    app = App()
    state = (await app.start())["state"]
    [record] = await app.adapter.find_many("verification")
    expires_at = record["expires_at"]
    assert isinstance(expires_at, datetime)
    assert timedelta(minutes=9) < expires_at - datetime.now(UTC) <= timedelta(minutes=10)
    past = datetime.now(UTC) - timedelta(seconds=1)
    await app.adapter.update("verification", [Where("id", str(record["id"]))], {"expires_at": past})

    await app.assert_refused(await app.finish(state), "state_mismatch")


async def test_old_states_are_removed() -> None:
    app = App()
    await app.start()
    await app.adapter.update_many(
        "verification", [], {"expires_at": datetime.now(UTC) - timedelta(seconds=1)}
    )
    await app.start()
    assert await app.adapter.count("verification") == 1


@pytest.mark.parametrize(
    "claims",
    [
        {"aud": "another-client"},
        {"aud": None},
        {"iss": "https://evil.example.com"},
        {"iss": None},
        {"exp": int(time.time()) - 120},
        {"exp": None},
        {"iat": int(time.time()) - 3700},
        {"iat": None},
        {"sub": None},
        {"sub": ""},
        {"email": None},
        {"email": "not an address"},
        {"nonce": "another-nonce"},
        {"nonce": None},
    ],
)
async def test_bad_claims(claims: dict[str, Any]) -> None:
    app = App()
    app.google.claims = claims
    await app.assert_refused(await app.sign_in(), "unable_to_get_user_info")


@pytest.mark.parametrize(
    ("key", "algorithm", "key_id"),
    [
        (OTHER_KEY, "RS256", "key-1"),
        (KEY, "RS384", "key-1"),
        (SECRET, "HS256", "key-1"),
        (None, "none", "key-1"),
        (KEY, "RS256", "unknown"),
    ],
)
async def test_bad_signatures(key: object, algorithm: str, key_id: str) -> None:
    app = App()
    app.google.signing_key, app.google.algorithm, app.google.key_id = key, algorithm, key_id
    await app.assert_refused(await app.sign_in(), "unable_to_get_user_info")


@pytest.mark.parametrize(
    ("status", "answer"),
    [(400, {}), (302, {}), (200, {"id_token": None}), (200, {"id_token": "not-a-token"})],
)
async def test_bad_token_answers(status: int, answer: dict[str, Any]) -> None:
    app = App()
    app.google.token_status, app.google.token_answer = status, answer
    await app.assert_refused(await app.sign_in(), "unable_to_get_user_info")


async def test_google_cannot_be_reached(caplog: pytest.LogCaptureFixture) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("secret detail", request=request)

    app = App()
    app.provider = Google(
        client_id=CLIENT_ID,
        client_secret="client-secret",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(fail)),
    )
    app.auth = Auth(
        secret=SECRET,
        base_url=ORIGIN,
        adapter=app.adapter,
        social_providers=[app.provider],
        trusted_origins=[APP],
    )
    with caplog.at_level(logging.WARNING):
        await app.assert_refused(await app.sign_in(), "unable_to_get_user_info")
    assert "client-secret" not in caplog.text and "the-code" not in caplog.text


async def test_keys_are_fetched_once_and_again_when_old() -> None:
    app = App()
    await app.sign_in()
    await app.sign_in()
    assert app.google.key_requests == 1

    app.provider._keys_expire_at = 0.0  # pyright: ignore[reportPrivateUsage]
    await app.sign_in()
    assert app.google.key_requests == 2


@pytest.mark.parametrize(
    ("allowed", "claim", "accepted"),
    [
        ("x.com", "x.com", True),
        ("x.com", "y.com", False),
        ("x.com", None, False),
        ("*", "y.com", True),
        ("*", None, False),
    ],
)
async def test_hosted_domain(allowed: str, claim: str | None, accepted: bool) -> None:
    app = App(hosted_domain=allowed)
    app.google.claims = {"hd": claim}
    location = await app.sign_in()
    if accepted:
        assert location == "/" and app.signed_in
    else:
        await app.assert_refused(location, "unable_to_get_user_info")


@pytest.mark.parametrize("field", ["callbackURL", "errorCallbackURL", "newUserCallbackURL"])
@pytest.mark.parametrize("url", ["https://evil.example.com/", "//evil.example.com"])
async def test_only_trusted_addresses(field: str, url: str) -> None:
    app = App()
    body = {"provider": "google", field: url}
    response = await app.request("POST", "/sign-in/social", body)

    assert response.status == 403
    assert await app.adapter.find_many("verification") == []


async def test_errors_go_to_the_error_page() -> None:
    app = App()
    parameters = await app.start(errorCallbackURL=f"{APP}/failed?from=google", callbackURL="/ok")
    location = await app.finish(parameters["state"], error="access_denied", code="")
    assert location == f"{APP}/failed?from=google&error=access_denied"
    assert not app.signed_in and app.google.token_requests == []


@pytest.mark.parametrize(
    ("query", "code"),
    [
        ({"error": "<script>"}, "oauth_error"),
        ({"error": "Call 555 now"}, "oauth_error"),
        ({"code": ""}, "no_code"),
    ],
)
async def test_what_the_address_says(query: dict[str, str], code: str) -> None:
    app = App()
    state = (await app.start())["state"]
    await app.assert_refused(await app.finish(state, **query), code)


async def test_the_callback_must_be_for_the_same_provider() -> None:
    app = App()
    state = (await app.start())["state"]
    response = await app.request(
        "GET", "/callback/github", query={"state": state, "code": "the-code"}
    )
    assert dict(response.headers)["location"] == "/?error=oauth_provider_not_found"
    assert app.google.token_requests == []


class OtherProvider(Google):
    id = "other"


async def test_a_sign_in_cannot_end_at_another_provider() -> None:
    app = App()
    other = OtherProvider(client_id="other", client_secret="secret")
    app.auth = Auth(
        secret=SECRET,
        base_url=ORIGIN,
        adapter=app.adapter,
        social_providers=[app.provider, other],
        trusted_origins=[APP],
    )
    state = (await app.start())["state"]
    response = await app.request("GET", "/callback/other", query={"state": state, "code": "x"})
    assert dict(response.headers)["location"] == "/?error=oauth_provider_not_found"


async def test_each_google_account_is_its_own_user() -> None:
    app = App()
    await app.sign_in()
    app.cookies.clear()
    app.google.claims = {"sub": "google-user-2", "email": "grace@example.com"}
    await app.sign_in()

    users = {item.email: item.id for item in await app.users()}
    assert sorted(users) == [EMAIL, "grace@example.com"]
    newest = (await app.adapter.find_many("session"))[-1]
    assert newest["user_id"] == users["grace@example.com"]


@pytest.mark.parametrize(
    ("body", "status", "code"),
    [
        ({"provider": "github"}, 404, "PROVIDER_NOT_FOUND"),
        ({"provider": "google", "idToken": {"token": "x"}}, 404, "ID_TOKEN_NOT_SUPPORTED"),
        ({}, 400, "VALIDATION_ERROR"),
        ({"provider": "google", "scopes": ["a"] * 21}, 400, "VALIDATION_ERROR"),
    ],
)
async def test_bad_requests(body: dict[str, Any], status: int, code: str) -> None:
    app = App()
    response = await app.request("POST", "/sign-in/social", body)
    assert (response.status, json.loads(response.body)["code"]) == (status, code)


async def test_another_site_cannot_start_a_sign_in() -> None:
    app = App()
    response = await app.request(
        "POST",
        "/sign-in/social",
        {"provider": "google"},
        headers={"origin": "https://evil.example.com"},
    )
    assert response.status == 403
    assert app.cookies == {}


async def test_long_values_from_google() -> None:
    app = App()
    app.google.claims = {"name": "a\0" * 300, "picture": "https://x.com/" + "a" * 3000}
    await app.sign_in()

    [user] = await app.users()
    assert user.name == "a" * 256
    assert user.image is None


@pytest.mark.parametrize("values", [("", "secret"), ("id", "")])
def test_credentials_are_required(values: Sequence[str]) -> None:
    with pytest.raises(ValueError):
        Google(client_id=values[0], client_secret=values[1])


def test_a_provider_is_listed_once() -> None:
    google = Google(client_id="id", client_secret="secret")
    with pytest.raises(ValueError):
        Auth(
            secret=SECRET,
            base_url=ORIGIN,
            adapter=MemoryAdapter(),
            social_providers=[google, google],
        )


async def test_a_new_google_user_has_the_default_role() -> None:
    app = App(admin=Admin())
    await app.sign_in()
    [user] = await app.users()
    assert (user.role, user.banned) == ("user", False)


async def test_a_banned_user_cannot_sign_in_with_google() -> None:
    app = App(admin=Admin())
    await app.sign_in()
    [user] = await app.users()
    assert await app.auth.ban_user(user.id)
    app.cookies.clear()

    assert await app.sign_in() == "/?error=banned"

    assert not app.signed_in
    assert await app.adapter.count("session") == 0


async def test_google_is_not_linked_to_a_banned_user() -> None:
    app = App(admin=Admin())
    user_id = await add_user(app, verified=True)
    assert await app.auth.ban_user(user_id)

    assert await app.sign_in() == "/?error=banned"

    assert [item["provider_id"] for item in await app.accounts()] == ["credential"]
