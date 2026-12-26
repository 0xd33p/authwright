import json
import logging
from datetime import timedelta
from typing import Any

import pytest

from authwright import Auth, SessionOptions
from authwright.http import AuthRequest
from authwright.memory import MemoryAdapter

SECRET = "0123456789abcdef0123456789abcdef"


def make_auth(**changes: Any) -> Auth:
    options: dict[str, Any] = {
        "secret": SECRET,
        "base_url": "https://api.example.com",
        "adapter": MemoryAdapter(),
    }
    return Auth(**(options | changes))


@pytest.mark.parametrize(
    "changes",
    [
        {"secret": "short-secret"},
        {"base_url": "api.example.com"},
        {"base_url": "ftp://api.example.com"},
        {"base_url": "https://"},
        {"base_url": "https://api.example.com/api/auth"},
        {"base_url": "https://user:pw@api.example.com"},
        {"base_path": "auth"},
        {"base_path": "/auth/"},
        {"cookie_prefix": "my app"},
        {"cookie_prefix": ""},
    ],
)
def test_invalid_configuration_is_rejected(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError) as error:
        make_auth(**changes)

    assert "short-secret" not in str(error.value)


@pytest.mark.parametrize(
    "options",
    [
        {"expires_in": timedelta(0)},
        {"expires_in": timedelta(days=401)},
        {"update_age": timedelta(-1)},
        {"fresh_age": timedelta(-1)},
    ],
)
def test_invalid_session_options_are_rejected(options: dict[str, timedelta]) -> None:
    with pytest.raises(ValueError):
        SessionOptions(**options)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/auth/unknown"),
        ("GET", "/api/auth/get-session/"),
        ("GET", "/api/auth"),
        ("GET", "/get-session"),
        ("GET", "/api/authget-session"),
        ("GET", "/api/auth/revoke-session"),
    ],
)
async def test_unknown_routes(method: str, path: str) -> None:
    response = await make_auth().handle(AuthRequest(method, path))

    assert (response.status, response.body) == (404, b"")


async def test_base_path_can_change() -> None:
    response = await make_auth(base_path="/auth").handle(AuthRequest("GET", "/auth/get-session"))

    assert (response.status, response.body) == (200, b"null")


@pytest.mark.parametrize(
    ("body", "content_type", "status", "code"),
    [
        (b"", "", 400, "VALIDATION_ERROR"),
        (b"[]", "application/json", 400, "VALIDATION_ERROR"),
        (b"{}", "application/json", 400, "VALIDATION_ERROR"),
        (b'{"token": 5}', "application/json; charset=utf-8", 400, "VALIDATION_ERROR"),
        (b'{"token": "\\ud800"}', "application/json", 400, "BAD_REQUEST"),
        (b"{bad", "application/json", 400, "BAD_REQUEST"),
        (b"\xff", "application/json", 400, "BAD_REQUEST"),
        (b"[" * 200_000, "application/json", 400, "BAD_REQUEST"),
        (b"token=x", "application/x-www-form-urlencoded", 415, "UNSUPPORTED_MEDIA_TYPE"),
        (b'{"token": "x"}', "text/plain", 415, "UNSUPPORTED_MEDIA_TYPE"),
        (b'{"token": "x"}', "", 415, "UNSUPPORTED_MEDIA_TYPE"),
        (b'{"token": "x"}', "application/json", 401, "UNAUTHORIZED"),
    ],
    ids=lambda value: str(value)[:20],
)
async def test_invalid_bodies(body: bytes, content_type: str, status: int, code: str) -> None:
    response = await make_auth().handle(
        AuthRequest(
            "POST", "/api/auth/revoke-session", headers={"Content-Type": content_type}, body=body
        )
    )

    assert response.status == status
    assert json.loads(response.body)["code"] == code


async def test_form_posts_are_rejected_by_endpoints_without_a_body() -> None:
    response = await make_auth().handle(
        AuthRequest(
            "POST",
            "/api/auth/revoke-sessions",
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=b"a=b",
        )
    )

    assert response.status == 415


async def test_validation_errors_do_not_repeat_the_input() -> None:
    response = await make_auth().handle(
        AuthRequest(
            "POST",
            "/api/auth/revoke-session",
            headers={"content-type": "application/json"},
            body=b'{"token": ["secret-value"]}',
        )
    )

    message = json.loads(response.body)["message"]
    assert message.startswith("[body.token] ")
    assert "secret-value" not in message


def test_requests_do_not_show_secrets() -> None:
    request = AuthRequest("POST", "/", {"cookie": "hidden"}, {"token": "hidden"}, b"hidden")

    assert "hidden" not in repr(request)


async def test_unexpected_errors_are_logged_and_hidden(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from authwright.endpoints import Endpoint, RequestContext

    async def fail(ctx: RequestContext) -> None:
        raise RuntimeError("database password")

    auth = make_auth()
    monkeypatch.setitem(auth.endpoints, ("GET", "/fail"), Endpoint("GET", "/fail", fail))

    with caplog.at_level(logging.ERROR, logger="authwright"):
        response = await auth.handle(AuthRequest("GET", "/api/auth/fail"))

    assert (response.status, response.body) == (500, b"")
    assert caplog.messages == ["GET /fail failed"]
