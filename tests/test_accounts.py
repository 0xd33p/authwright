import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from test_google import APP, EMAIL, SESSION_COOKIE, STATE_COOKIE, App

from authwright import Admin, Auth, EmailPassword, RateLimitOptions, User
from authwright.adapter import Adapter, Where
from authwright.http import AuthRequest

PASSWORD = "password123"


async def sign_up(app: App, email: str = EMAIL) -> str:
    body = {"name": "Ada", "email": email, "password": PASSWORD}
    response = await app.request("POST", "/sign-up/email", body)
    assert response.status == 200, response.body
    return json.loads(response.body)["user"]["id"]


async def start_link(app: App, **body: Any) -> dict[str, str]:
    response = await app.request("POST", "/link-social", {"provider": "google"} | body)
    assert response.status == 200, response.body
    url = str(json.loads(response.body)["url"])
    parameters = {name: values[0] for name, values in parse_qs(urlsplit(url).query).items()}
    app.google.nonce = parameters["nonce"]
    return parameters


async def link(app: App, **body: Any) -> str:
    parameters = await start_link(app, errorCallbackURL="/failed", **body)
    return await app.finish(parameters["state"])


async def accounts(app: App) -> list[dict[str, Any]]:
    response = await app.request("GET", "/list-accounts")
    assert response.status == 200, response.body
    return json.loads(response.body)


async def providers(app: App, user_id: str) -> list[str]:
    rows = await app.adapter.find_many("account", [Where("user_id", user_id)])
    return sorted(str(row["provider_id"]) for row in rows)


async def unlink(app: App, account_id: str) -> tuple[int, Any]:
    response = await app.request("POST", "/unlink-account", {"accountId": account_id})
    return response.status, json.loads(response.body)


async def age_sessions(app: App) -> None:
    past = datetime.now(UTC) - timedelta(days=2)
    await app.adapter.update_many("session", [], {"created_at": past})


async def test_link_list_and_unlink(adapter: Adapter) -> None:
    app = App(adapter)
    user_id = await sign_up(app)
    before = app.cookies[SESSION_COOKIE]

    assert await link(app, callbackURL=f"{APP}/settings") == f"{APP}/settings"

    assert app.cookies[SESSION_COOKIE] == before  # Linking does not sign in again.
    assert await providers(app, user_id) == ["credential", "google"]
    credential, google = await accounts(app)
    assert set(google) == {
        "id", "providerId", "accountId", "userId", "createdAt", "updatedAt", "scopes",
    }  # fmt: skip
    assert (google["providerId"], google["accountId"]) == ("google", "google-user-1")
    assert google["scopes"] == ["openid", "email", "profile"]
    assert google["createdAt"].endswith("Z") and credential["scopes"] == []

    assert await unlink(app, google["id"]) == (200, {"status": True})
    assert await providers(app, user_id) == ["credential"]


async def test_the_routes_need_a_session() -> None:
    app = App()
    assert (await app.request("GET", "/list-accounts")).status == 401
    assert (await app.request("POST", "/link-social", {"provider": "google"})).status == 401
    assert (await unlink(app, "x"))[0] == 401


async def test_linking_and_unlinking_need_a_fresh_session() -> None:
    app = App()
    await sign_up(app)
    [account] = await accounts(app)
    await age_sessions(app)

    response = await app.request("POST", "/link-social", {"provider": "google"})
    assert (response.status, json.loads(response.body)["code"]) == (403, "SESSION_NOT_FRESH")
    status, body = await unlink(app, account["id"])
    assert (status, body["code"]) == (403, "SESSION_NOT_FRESH")
    assert len(await accounts(app)) == 1  # Reading does not need it.


@pytest.mark.parametrize(
    ("claims", "error"),
    [
        ({"email": "other@example.com"}, "email_does_not_match"),
        ({"email_verified": False}, "unable_to_link_account"),
    ],
)
async def test_what_cannot_be_linked(claims: dict[str, Any], error: str) -> None:
    app = App()
    user_id = await sign_up(app)
    app.google.claims = claims

    assert await link(app) == f"/failed?error={error}"
    assert await providers(app, user_id) == ["credential"]


async def test_the_address_is_compared_without_case() -> None:
    app = App()
    user_id = await sign_up(app)
    app.google.claims = {"email": EMAIL.upper()}
    assert await link(app, callbackURL="/done") == "/done"
    assert await providers(app, user_id) == ["credential", "google"]


async def test_an_account_of_another_user_is_not_moved(adapter: Adapter) -> None:
    app = App(adapter)
    await app.sign_in()  # Google user 1 now belongs to a user of its own.
    [owner] = await app.users()
    app.cookies.clear()
    other = await sign_up(app, "other@example.com")
    app.google.claims = {"email": "other@example.com"}  # The same account at Google.
    before = await app.adapter.find_many("account", [Where("user_id", owner.id)])

    assert await link(app) == "/failed?error=account_already_linked_to_different_user"

    # Not moved, and not even its tokens are written.
    assert await app.adapter.find_many("account", [Where("user_id", owner.id)]) == before
    assert await providers(app, other) == ["credential"]
    assert [item["userId"] for item in await accounts(app)] == [other]


async def test_linking_again_keeps_one_row() -> None:
    app = App()
    user_id = await sign_up(app)
    await link(app, callbackURL="/done")
    assert await link(app, callbackURL="/done") == "/done"
    assert await providers(app, user_id) == ["credential", "google"]


@pytest.mark.parametrize("what_happens", ["signed out", "another user", "banned"])
async def test_the_same_user_must_still_be_signed_in(what_happens: str) -> None:
    app = App(admin=Admin())
    user_id = await sign_up(app)
    parameters = await start_link(app, errorCallbackURL="/failed")
    state = app.cookies[STATE_COOKIE]
    if what_happens == "banned":
        await app.auth.ban_user(user_id)
    else:
        app.cookies.pop(SESSION_COOKIE)
    if what_happens == "another user":
        await sign_up(app, "other@example.com")
    app.cookies[STATE_COOKIE] = state

    location = await app.finish(parameters["state"])

    assert location == "/failed?error=unable_to_link_account"
    assert await app.adapter.count("account", [Where("provider_id", "google")]) == 0


async def test_another_browser_cannot_finish_a_link() -> None:
    app = App()
    await sign_up(app)
    parameters = await start_link(app)
    app.cookies.pop(STATE_COOKIE)

    assert await app.finish(parameters["state"]) == "/?error=state_mismatch"
    assert await app.adapter.count("account", [Where("provider_id", "google")]) == 0


@pytest.mark.parametrize("field", ["callbackURL", "errorCallbackURL"])
async def test_a_link_does_not_redirect_elsewhere(field: str) -> None:
    app = App()
    await sign_up(app)
    body = {"provider": "google", field: "https://evil.example/"}
    assert (await app.request("POST", "/link-social", body)).status == 403


async def test_link_refuses_what_sign_in_refuses() -> None:
    app = App()
    await sign_up(app)
    response = await app.request("POST", "/link-social", {"provider": "gitlab"})
    assert json.loads(response.body)["code"] == "PROVIDER_NOT_FOUND"
    body = {"provider": "google", "idToken": {"token": "x"}}
    assert (await app.request("POST", "/link-social", body)).status == 404
    response = await app.request(
        "POST", "/link-social", {"provider": "google"}, headers={"origin": "https://evil.example"}
    )
    assert response.status == 403


async def test_the_last_way_in_stays() -> None:
    app = App()
    user_id = await sign_up(app)
    [credential] = await accounts(app)

    status, body = await unlink(app, credential["id"])

    assert (status, body["code"]) == (400, "FAILED_TO_UNLINK_LAST_ACCOUNT")
    assert await providers(app, user_id) == ["credential"]


async def test_the_password_can_go_once_google_is_linked() -> None:
    app = App()
    user_id = await sign_up(app)
    await link(app)
    credential, _ = await accounts(app)

    assert (await unlink(app, credential["id"]))[0] == 200
    assert await providers(app, user_id) == ["google"]
    body = {"email": EMAIL, "password": PASSWORD}
    assert (await app.request("POST", "/sign-in/email", body)).status == 401


@pytest.mark.parametrize("turned_off", ["passwords", "google"])
async def test_an_account_that_cannot_sign_in_does_not_count(turned_off: str) -> None:
    app = App()
    await sign_up(app)
    await link(app)
    credential, google = await accounts(app)
    app.auth = Auth(
        secret="a-secret-that-is-long-enough-for-tests",
        base_url="https://api.example.com",
        adapter=app.adapter,
        email_password=None if turned_off == "passwords" else EmailPassword(),
        social_providers=[] if turned_off == "google" else [app.provider],
        trusted_origins=[APP],
        rate_limit=RateLimitOptions(enabled=False),
    )
    # Removing the one that works would leave only the one that does not.
    working = google if turned_off == "passwords" else credential

    status, body = await unlink(app, working["id"])

    assert (status, body["code"]) == (400, "FAILED_TO_UNLINK_LAST_ACCOUNT")


async def test_the_account_of_another_user_cannot_be_unlinked() -> None:
    app = App()
    victim = await sign_up(app)
    await link(app)
    theirs = (await accounts(app))[1]["id"]
    app.cookies.clear()
    await sign_up(app, "eve@example.com")

    status, body = await unlink(app, theirs)

    assert (status, body["code"]) == (400, "ACCOUNT_NOT_FOUND")
    assert await providers(app, victim) == ["credential", "google"]


async def test_two_unlinks_at_once_leave_one_account(adapter: Adapter) -> None:
    app = App(adapter)
    for attempt in range(10):
        email = f"user{attempt}@example.com"
        user = User(name="Ada", email=email, email_verified=True)
        await app.adapter.create("user", user.to_record())
        app.google.claims = {"email": email, "sub": f"google-{attempt}"}
        app.cookies.clear()
        await app.sign_in()
        [google] = await app.adapter.find_many("account", [Where("user_id", user.id)])
        # A second way in.
        second = google | {"id": f"second-{attempt}", "account_id": f"second-{attempt}"}
        await app.adapter.create("account", second)

        results = await asyncio.gather(
            unlink(app, str(google["id"])), unlink(app, str(second["id"]))
        )

        assert sorted(status for status, _ in results) == [200, 400], results
        assert await providers(app, user.id) == ["google"]


async def test_two_links_that_finish_together_save_one_row(adapter: Adapter) -> None:
    app = App(adapter)
    nonces: dict[str, str] = {}
    make_token = app.google.id_token

    def token_for_the_code() -> str:
        # Each flow has its own nonce, and the two run at the same time.
        app.google.nonce = nonces[app.google.token_requests[-1]["code"]]
        return make_token()

    app.google.id_token = token_for_the_code  # type: ignore[method-assign]

    async def finish(state: str, cookie: str, code: str) -> str:
        cookies = app.cookies | {STATE_COOKIE: cookie}
        header = "; ".join(f"{name}={value}" for name, value in cookies.items())
        response = await app.auth.handle(
            AuthRequest(
                "GET",
                "/api/auth/callback/google",
                headers={"cookie": header},
                query={"state": state, "code": code},
            )
        )
        return dict(response.headers)["location"]

    for attempt in range(10):
        email = f"user{attempt}@example.com"
        app.cookies.clear()
        user_id = await sign_up(app, email)
        app.google.claims = {"email": email, "sub": f"google-{attempt}"}
        flows: list[tuple[str, str, str]] = []
        for code in (f"first-{attempt}", f"second-{attempt}"):
            parameters = await start_link(app)
            nonces[code] = parameters["nonce"]
            flows.append((parameters["state"], app.cookies[STATE_COOKIE], code))

        locations = await asyncio.gather(*(finish(*flow) for flow in flows))

        assert locations == ["/", "/"]
        assert await providers(app, user_id) == ["credential", "google"]
