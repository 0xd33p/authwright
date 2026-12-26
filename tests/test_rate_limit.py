import asyncio
import json
import logging
from datetime import timedelta
from typing import Any

import pytest

from authwright import Auth, EmailPassword, RateLimitOptions, RateLimitRule, rate_limit
from authwright.adapter import Adapter
from authwright.http import AuthRequest, AuthResponse
from authwright.memory import MemoryAdapter

SECRET = "a-secret-that-is-long-enough-for-tests"
ORIGIN = "https://api.example.com"
IP = "203.0.113.7"
ADA = {"name": "Ada", "email": "ada@example.com", "password": "password123"}


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000_000

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += int(seconds * 1000)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(rate_limit, "_now_ms", clock)
    return clock


def make_auth(options: RateLimitOptions | None = None, adapter: Adapter | None = None) -> Auth:
    return Auth(
        secret=SECRET,
        base_url=ORIGIN,
        adapter=adapter or MemoryAdapter(),
        email_password=EmailPassword(),
        rate_limit=options,
    )


async def call(
    auth: Auth,
    path: str = "/sign-in/email",
    *,
    ip: str | None = IP,
    method: str = "POST",
    body: object = None,
    headers: dict[str, str] | None = None,
) -> AuthResponse:
    return await auth.handle(
        AuthRequest(
            method,
            f"/api/auth{path}",
            headers={"content-type": "application/json", **(headers or {})},
            body=b"" if body is None else json.dumps(body).encode(),
            client_ip=ip,
        )
    )


async def statuses(
    auth: Auth, times: int, path: str = "/sign-in/email", **kwargs: Any
) -> list[int]:
    return [(await call(auth, path, **kwargs)).status for _ in range(times)]


def limited(results: list[int]) -> list[bool]:
    return [status == 429 for status in results]


@pytest.mark.parametrize("path", ["/sign-in/email", "/sign-up/email"])
async def test_sign_in_and_sign_up_allow_three_requests(path: str, clock: Clock) -> None:
    auth = make_auth()

    assert limited(await statuses(auth, 4, path)) == [False, False, False, True]


async def test_blocked_response_matches_upstream(clock: Clock) -> None:
    auth = make_auth()
    await statuses(auth, 3)
    clock.advance(2.5)

    response = await call(auth)

    assert response.status == 429
    assert dict(response.headers) == {"content-type": "application/json", "x-retry-after": "8"}
    assert json.loads(response.body) == {"message": "Too many requests. Please try again later."}


async def test_blocked_requests_do_not_extend_the_wait(clock: Clock) -> None:
    auth = make_auth()
    await statuses(auth, 3)
    clock.advance(9.999)
    assert (await call(auth)).status == 429

    clock.advance(0.001)

    assert limited(await statuses(auth, 4)) == [False, False, False, True]


async def test_the_window_starts_at_the_last_allowed_request(clock: Clock) -> None:
    auth = make_auth()
    results: list[int] = []
    for _ in range(4):
        results.append((await call(auth)).status)
        clock.advance(9)

    assert limited(results) == [False, False, False, True]


async def test_a_blocked_sign_in_does_not_sign_in(clock: Clock) -> None:
    adapter = MemoryAdapter()
    auth = make_auth(adapter=adapter)
    await call(auth, "/sign-up/email", body=ADA)
    credentials = {"email": ADA["email"], "password": ADA["password"]}
    await statuses(auth, 3, body={**credentials, "password": "wrong-password"})

    response = await call(auth, body=credentials)

    assert response.status == 429
    assert "set-cookie" not in dict(response.headers)
    assert await adapter.count("session") == 1


async def test_other_routes_allow_a_hundred_requests(clock: Clock) -> None:
    auth = make_auth()

    results = await statuses(auth, 101, "/get-session", method="GET")

    assert results == [200] * 100 + [429]


@pytest.mark.parametrize(
    ("path", "max_requests", "seconds"),
    [
        ("/change-password", 3, 10),
        ("/change-email", 3, 10),
        ("/request-password-reset", 3, 60),
        ("/send-verification-email", 3, 60),
        ("/verify-password", 3, 10),
        ("/delete-user", 3, 10),
    ],
)
async def test_stricter_default_limits(
    path: str, max_requests: int, seconds: int, clock: Clock
) -> None:
    limiter = rate_limit.RateLimiter(RateLimitOptions(), MemoryAdapter())

    results = [await limiter.check(path, IP) for _ in range(max_requests + 1)]

    assert results == [None] * max_requests + [seconds]


async def test_the_deletion_link_has_the_general_limit(clock: Clock) -> None:
    limiter = rate_limit.RateLimiter(RateLimitOptions(), MemoryAdapter())

    results = [await limiter.check("/delete-user/callback", IP) for _ in range(4)]

    assert results == [None] * 4


@pytest.mark.parametrize("path", ["/verify-password", "/delete-user"])
async def test_password_checking_limits_can_be_changed(path: str, clock: Clock) -> None:
    rules = {path: RateLimitRule(window=timedelta(seconds=10), max=5)}
    limiter = rate_limit.RateLimiter(RateLimitOptions(rules=rules), MemoryAdapter())

    results = [await limiter.check(path, IP) for _ in range(6)]

    assert results == [None] * 5 + [10]


async def test_cross_site_requests_are_counted(clock: Clock) -> None:
    auth = make_auth()
    headers = {"origin": "https://evil.example", "cookie": "a=b"}

    assert await statuses(auth, 4, headers=headers) == [403, 403, 403, 429]


async def test_unknown_routes_are_not_counted(clock: Clock) -> None:
    auth = make_auth(RateLimitOptions(max=1))

    assert await statuses(auth, 3, "/nothing", method="GET") == [404, 404, 404]


async def test_each_client_and_route_has_its_own_count(clock: Clock) -> None:
    auth = make_auth()
    await statuses(auth, 3)

    assert (await call(auth)).status == 429
    assert (await call(auth, ip="203.0.113.8")).status != 429
    assert (await call(auth, "/sign-up/email")).status != 429


@pytest.mark.parametrize(
    ("first", "second", "shared"),
    [
        ("2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff", True),
        ("2001:db8:1:2::1", "2001:db8:1:3::1", False),
        ("203.0.113.7", "::ffff:203.0.113.7", True),
        ("203.0.113.7", "::ffff:203.0.113.8", False),
        (None, "", True),
        (None, "not an address", True),
    ],
)
async def test_addresses_are_grouped(
    first: str | None, second: str | None, shared: bool, clock: Clock
) -> None:
    auth = make_auth()
    await statuses(auth, 3, ip=first)

    assert ((await call(auth, ip=second)).status == 429) is shared


async def test_unknown_address_is_reported_once(
    clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    auth = make_auth()

    with caplog.at_level(logging.WARNING, "authwright.rate_limit"):
        await statuses(auth, 2, ip=None)

    assert len(caplog.records) == 1


async def test_rules_replace_the_defaults(clock: Clock) -> None:
    rules = {"/sign-in/email": RateLimitRule(window=timedelta(seconds=60), max=1)}
    auth = make_auth(RateLimitOptions(rules=rules))

    assert limited(await statuses(auth, 2)) == [False, True]
    clock.advance(59)
    assert (await call(auth)).status == 429


async def test_a_rule_can_turn_the_limit_off(clock: Clock) -> None:
    auth = make_auth(RateLimitOptions(rules={"/sign-in/*": False}))

    assert 429 not in await statuses(auth, 10)


@pytest.mark.parametrize(
    ("pattern", "matches"),
    [
        ("/sign-in/*", True),
        ("/**", True),
        ("/sign-in/emai?", True),
        ("/*", False),
        ("/sign-in", False),
        ("/sign-in/email/*", False),
    ],
)
async def test_rule_patterns(pattern: str, matches: bool, clock: Clock) -> None:
    auth = make_auth(RateLimitOptions(rules={pattern: False}))

    assert (429 not in await statuses(auth, 4)) is matches


async def test_the_first_matching_rule_wins(clock: Clock) -> None:
    one = RateLimitRule(window=timedelta(seconds=10), max=1)
    auth = make_auth(RateLimitOptions(rules={"/sign-in/*": one, "/sign-in/email": False}))

    assert limited(await statuses(auth, 2)) == [False, True]


async def test_it_can_be_turned_off(clock: Clock) -> None:
    auth = make_auth(RateLimitOptions(enabled=False))

    assert 429 not in await statuses(auth, 10)


async def test_memory_is_bounded(clock: Clock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rate_limit, "_MAX_MEMORY_KEYS", 10)
    auth = make_auth()
    await statuses(auth, 3, ip="198.51.100.1")
    for number in range(20):
        await call(auth, ip=f"203.0.113.{number}")

    # The oldest count was dropped to make room.
    assert (await call(auth, ip="198.51.100.1")).status != 429


async def test_database_counts_are_shared(adapter: Adapter, clock: Clock) -> None:
    options = RateLimitOptions(storage="database")
    first, second = make_auth(options, adapter), make_auth(options, adapter)

    await statuses(first, 2)

    assert limited(await statuses(second, 2)) == [False, True]
    row = await adapter.find_one("rate_limit", [])
    assert row is not None
    assert (row["key"], row["count"], row["last_request"]) == (
        f"{IP}|/sign-in/email",
        3,
        clock.now,
    )


async def test_database_window_starts_over(adapter: Adapter, clock: Clock) -> None:
    auth = make_auth(RateLimitOptions(storage="database"), adapter)
    await statuses(auth, 3)
    clock.advance(9.999)
    response = await call(auth)
    assert (response.status, dict(response.headers)["x-retry-after"]) == (429, "1")

    clock.advance(0.001)

    assert limited(await statuses(auth, 4)) == [False, False, False, True]


@pytest.mark.parametrize("existing", [0, 2, 3])
async def test_simultaneous_requests_cannot_pass_the_limit(
    adapter: Adapter, clock: Clock, existing: int
) -> None:
    auth = make_auth(RateLimitOptions(storage="database"), adapter)
    await statuses(auth, existing)
    if existing == 3:
        clock.advance(10)  # Everyone tries to start the new window at once.

    responses = await asyncio.gather(*(call(auth) for _ in range(20)))

    allowed = sum(response.status != 429 for response in responses)
    assert allowed == (1 if existing == 2 else 3)
    assert 500 not in [response.status for response in responses]


async def test_old_database_rows_are_deleted(adapter: Adapter, clock: Clock) -> None:
    auth = make_auth(RateLimitOptions(storage="database"), adapter)
    await call(auth, ip="198.51.100.1")
    await call(auth)
    clock.advance(3601)  # Longer than every window.

    await call(auth)

    assert await adapter.count("rate_limit") == 1


async def test_cleaning_up_cannot_block_a_request(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter = MemoryAdapter()

    async def fail(*_: object) -> int:
        raise RuntimeError("no connection")

    monkeypatch.setattr(adapter, "delete_many", fail)
    auth = make_auth(RateLimitOptions(storage="database"), adapter)
    await call(auth)
    clock.advance(10)

    assert (await call(auth)).status not in (429, 500)


async def test_a_database_error_does_not_skip_the_limit(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter = MemoryAdapter()

    async def fail(*_: object) -> None:
        raise RuntimeError("no connection")

    monkeypatch.setattr(adapter, "find_one", fail)
    auth = make_auth(RateLimitOptions(storage="database"), adapter)

    assert (await call(auth, "/sign-up/email", body=ADA)).status == 500
    assert await adapter.count("user") == 0


@pytest.mark.parametrize(
    "options",
    [
        {"max": 0},
        {"window": timedelta(0)},
        {"storage": "redis"},
        {"rules": {"sign-in": False}},
    ],
)
def test_invalid_options_are_refused(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        RateLimitOptions(**options)
