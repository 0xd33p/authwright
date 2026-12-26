"""Limits how often one client can call an authentication route."""

import ipaddress
import logging
import math
import re
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol

from authwright._ids import generate_id
from authwright.adapter import Adapter, UniqueViolationError, Where
from authwright.options import RateLimitOptions, RateLimitRule

logger = logging.getLogger(__name__)

_SIGN_IN_PREFIXES = ("/sign-in", "/sign-up", "/change-password", "/change-email")
_SIGN_IN_RULE = RateLimitRule(window=timedelta(seconds=10), max=3)
# These check a password too. better-auth gives them the general limit.
_PASSWORD_PATHS = frozenset({"/verify-password", "/delete-user"})
_EMAIL_PATHS = frozenset({"/request-password-reset", "/send-verification-email"})
_EMAIL_RULE = RateLimitRule(window=timedelta(seconds=60), max=3)

# Shared by every request without a usable address, so that leaving it out gains nothing.
_UNKNOWN_CLIENT = "no-trusted-ip"
_MAX_MEMORY_KEYS = 100_000
_MODEL = "rate_limit"


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def _milliseconds(value: timedelta) -> int:
    return value // timedelta(milliseconds=1)


def _seconds_until(end: int, now: int) -> int:
    return max(1, math.ceil((end - now) / 1000))


def client_key(client_ip: str | None) -> str | None:
    """Return what requests from this address are counted under, or `None` if unknown.

    One IPv6 user usually has a whole /64 network, so those addresses are counted together.
    """
    try:
        address = ipaddress.ip_address(client_ip or "")
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv4Address):
        return str(address)
    if address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    network = int(address) >> 64 << 64
    return str(ipaddress.IPv6Address(network))


class _Storage(Protocol):
    async def consume(self, key: str, rule: RateLimitRule) -> int | None:
        """Count a request. Return `None`, or the seconds to wait if it is over the limit."""
        ...

    async def refund(self, key: str) -> None:
        """Take one counted request back."""
        ...


@dataclass(slots=True)
class _Entry:
    count: int
    expires_at: int
    """One window after the last allowed request."""


class _MemoryStorage:
    """Counts in this process. It never awaits, so simultaneous requests cannot pass twice."""

    def __init__(self) -> None:
        self._entries: OrderedDict[str, _Entry] = OrderedDict()

    async def consume(self, key: str, rule: RateLimitRule) -> int | None:
        now = _now_ms()
        window = _milliseconds(rule.window)
        entry = self._entries.get(key)
        if entry is None or now >= entry.expires_at:
            self._entries[key] = _Entry(1, now + window)
            self._entries.move_to_end(key)
            if len(self._entries) > _MAX_MEMORY_KEYS:
                self._prune(now)
            return None
        if entry.count >= rule.max:
            return _seconds_until(entry.expires_at, now)
        entry.count += 1
        entry.expires_at = now + window
        self._entries.move_to_end(key)
        return None

    async def refund(self, key: str) -> None:
        entry = self._entries.get(key)
        if entry is not None:
            entry.count -= 1
            if entry.count <= 0:
                del self._entries[key]

    def _prune(self, now: int) -> None:
        for key in [key for key, entry in self._entries.items() if now >= entry.expires_at]:
            del self._entries[key]
        # Make some room, so that a flood of new addresses does not prune on every request.
        while len(self._entries) > _MAX_MEMORY_KEYS * 9 // 10:
            self._entries.popitem(last=False)


class _DatabaseStorage:
    """Counts in the database, which every server process shares."""

    def __init__(self, adapter: Adapter, longest_window: timedelta) -> None:
        self._adapter = adapter
        self._longest_window = _milliseconds(longest_window)

    async def consume(self, key: str, rule: RateLimitRule) -> int | None:
        now = _now_ms()
        window = _milliseconds(rule.window)
        same_key = Where("key", key)
        # Every write is conditional. If another request changed the row first, read it again.
        while True:
            row = await self._adapter.find_one(_MODEL, [same_key])
            if row is None:
                record = {"id": generate_id(), "key": key, "count": 1, "last_request": now}
                try:
                    await self._adapter.create(_MODEL, record)
                except UniqueViolationError:
                    continue
                return None

            last_request = _as_int(row["last_request"])
            if now - last_request >= window:
                if await self._adapter.increment_one(
                    _MODEL,
                    [same_key, Where("last_request", last_request, "lte")],
                    {},
                    {"count": 1, "last_request": now},
                ):
                    await self._prune(now)
                    return None
                continue

            if await self._adapter.increment_one(
                _MODEL,
                [same_key, Where("count", rule.max, "lt")],
                {"count": 1},
                {"last_request": now},
            ):
                return None

            row = await self._adapter.find_one(_MODEL, [same_key])
            if row is None:
                continue
            last_request = _as_int(row["last_request"])
            if now - last_request < window and _as_int(row["count"]) >= rule.max:
                return _seconds_until(last_request + window, now)

    async def refund(self, key: str) -> None:
        await self._adapter.increment_one(
            _MODEL, [Where("key", key), Where("count", 0, "gt")], {"count": -1}, {}
        )

    async def _prune(self, now: int) -> None:
        try:
            await self._adapter.delete_many(
                _MODEL, [Where("last_request", now - self._longest_window, "lt")]
            )
        except Exception:
            logger.exception("Could not delete old rate limit rows")


def _as_int(value: object) -> int:
    if not isinstance(value, int):
        raise TypeError("A rate limit column is not an integer")
    return value


def _compile(pattern: str) -> re.Pattern[str]:
    """`*` and `?` match within one part of a path, and `**` matches across parts."""
    parts = re.split(r"(\*\*|\*|\?)", pattern)
    wildcards = {"**": ".*", "*": "[^/]*", "?": "[^/]"}
    return re.compile("".join(wildcards.get(part, re.escape(part)) for part in parts))


class RateLimiter:
    def __init__(self, options: RateLimitOptions, adapter: Adapter) -> None:
        self._default = RateLimitRule(window=options.window, max=options.max)
        self._rules = [(_compile(path), rule) for path, rule in options.rules.items()]
        self._enabled = options.enabled
        self._warned = False
        custom = [rule for rule in options.rules.values() if isinstance(rule, RateLimitRule)]
        self._account = options.account if options.enabled else None
        self._recipient = options.recipient if options.enabled else None
        extra = [rule for rule in (self._account, self._recipient) if rule]
        rules = (self._default, _SIGN_IN_RULE, _EMAIL_RULE, *custom, *extra)
        longest = max(rule.window for rule in rules)
        self._storage: _Storage
        self._accounts: _Storage
        if options.storage == "database":
            self._storage = self._accounts = _DatabaseStorage(adapter, longest)
        else:
            # Apart, so that a flood of new addresses cannot push an account's count out.
            self._storage, self._accounts = _MemoryStorage(), _MemoryStorage()

    @property
    def limits_accounts(self) -> bool:
        return self._account is not None

    async def count_attempt(self, key: str) -> int | None:
        """Count a password check. Return `None`, or the seconds to wait."""
        return await self._accounts.consume(key, self._account) if self._account else None

    async def refund_attempt(self, key: str) -> None:
        if self._account:
            await self._accounts.refund(key)

    async def count_email(self, key: str) -> int | None:
        """Count an email. Return `None`, or the seconds to wait."""
        return await self._accounts.consume(key, self._recipient) if self._recipient else None

    async def check(self, path: str, client_ip: str | None) -> int | None:
        """Count a request. Return `None`, or the seconds to wait if it is over the limit."""
        rule = self._rule(path) if self._enabled else None
        if not rule:
            return None
        client = client_key(client_ip)
        if client is None and not self._warned:
            self._warned = True
            logger.warning(
                "The client address is unknown, so rate limits are shared by all such clients"
            )
        return await self._storage.consume(f"{client or _UNKNOWN_CLIENT}|{path}", rule)

    def _rule(self, path: str) -> RateLimitRule | None:
        for pattern, rule in self._rules:
            if pattern.fullmatch(path):
                return rule if isinstance(rule, RateLimitRule) else None
        if path.startswith(_SIGN_IN_PREFIXES) or path in _PASSWORD_PATHS:
            return _SIGN_IN_RULE
        if path in _EMAIL_PATHS:
            return _EMAIL_RULE
        return self._default
