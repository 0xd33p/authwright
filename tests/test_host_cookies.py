import json
from typing import Any

import pytest

from authwright import Auth, EmailPassword
from authwright.cookies import sign
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://app.example.com"


def make_auth(**options: Any) -> Auth:
    options.setdefault("base_url", ORIGIN)
    return Auth(secret=SECRET, adapter=MemoryAdapter(), email_password=EmailPassword(), **options)


async def post(auth: Auth, path: str, body: object, cookie: str = "") -> AuthResponse:
    headers = {"origin": ORIGIN, "content-type": "application/json"}
    if cookie:
        headers["cookie"] = cookie
    return await auth.handle(
        AuthRequest("POST", f"/api/auth{path}", headers=headers, body=json.dumps(body).encode())
    )


def set_cookies(response: AuthResponse) -> dict[str, str]:
    return {
        value.partition("=")[0]: value for name, value in response.headers if name == "set-cookie"
    }


async def session_of(auth: Auth, cookie: str) -> object:
    return await auth.get_session(AuthRequest("GET", "/", headers={"cookie": cookie}))


@pytest.mark.parametrize("remember", [True, False])
async def test_every_cookie_is_host_prefixed(remember: bool) -> None:
    auth = make_auth(host_prefixed_cookies=True)
    body = {"name": "Ada", "email": "ada@example.com", "password": "password123"}
    response = await post(auth, "/sign-up/email", body | {"rememberMe": remember})
    cookies = set_cookies(response)

    assert cookies and all(name.startswith("__Host-better-auth.") for name in cookies)
    for value in cookies.values():
        # What a browser demands of a `__Host-` cookie.
        parts = value.split("; ")
        assert "Secure" in parts and "Path=/" in parts
        assert not any(part.lower().startswith("domain=") for part in parts)

    session = cookies["__Host-better-auth.session_token"].partition(";")[0]
    assert await session_of(auth, session) is not None
    cleared = set_cookies(await post(auth, "/sign-out", {}, session))
    assert cleared and all(name.startswith("__Host-") for name in cleared)


@pytest.mark.parametrize("planted", ["__Secure-better-auth", "better-auth"])
async def test_a_cookie_without_the_prefix_is_ignored(planted: str) -> None:
    auth = make_auth(host_prefixed_cookies=True)
    body = {"name": "Eve", "email": "eve@example.com", "password": "password123"}
    response = await post(auth, "/sign-up/email", body)
    token = json.loads(response.body)["token"]
    # A real, signed session, under a name that a sibling subdomain could set.
    value = sign(token, SECRET)

    assert await session_of(auth, f"__Host-better-auth.session_token={value}") is not None
    assert await session_of(auth, f"{planted}.session_token={value}") is None


async def test_the_default_names_are_those_of_better_auth() -> None:
    body = {"name": "Ada", "email": "ada@example.com", "password": "password123"}
    cookies = set_cookies(await post(make_auth(), "/sign-up/email", body))
    assert "__Secure-better-auth.session_token" in cookies


def test_the_prefix_needs_https() -> None:
    with pytest.raises(ValueError, match="https"):
        make_auth(base_url="http://localhost:8000", host_prefixed_cookies=True)


def test_no_cookie_name_is_left_out() -> None:
    cookies = make_auth(host_prefixed_cookies=True).context.cookies
    # Covers cookies that the flow above does not set, such as the state of a social sign-in.
    names = [value for name, value in vars(cookies).items() if not name.startswith("_")]
    assert len(names) >= 3 and all(name.startswith("__Host-") for name in names)
