import asyncio
import hashlib
import logging
import threading
from typing import Any

import pytest

from authwright import PasswordHasher, ScryptHasher

# Created with hashPassword from @better-auth/utils 0.5.3.
BETTER_AUTH_HASHES = {
    "correct horse battery staple": (
        "672c23697a130dbe34818134a9c582e9:"
        "93b9e0be7b89a850d847638cbe99028fbbaf394c623519b6ba3e21eca22749ad"
        "9332470ad6cc4f14f51e73bdb05f12567038814c4c0b71a450314b1ec42c86d7"
    ),
    # A ligature, a circled digit and a combining ring, which NFKC changes.
    "\ufb01le-\u2460-A\u030angstr\u00f6m-пароль-🔑": (
        "11f3904a511b5d7b59a5e829c45153fc:"
        "9b213353aab15806f69a818eccafde54634d3109db0c4b8369cef7b671878a7d"
        "9165e17ba5c5337530ab00cd94837960bd7a6e328ff05d2c7ab6871938b9bb52"
    ),
    "": (
        "e9e99026b24cd541e0d950d94eb90579:"
        "8cf5dca5945be0376c2443021739cbad2beeaaf5ce0d2024520cda6dd644545a"
        "4f7651b0be8e9ac03c705e375ce50544569d7b026cd69d79a3217cd04445e72f"
    ),
    "bad-\ud800-surrogate": (
        "f7e52097bc72c3662a21836ef1cae7c3:"
        "a02726a97b47bbdc8da337967986951b3891eee43c8dd13b90b849441c4f0ba4"
        "c538cedd96c815cfece522684f11749364c4902695acf41335fc36065569ee1e"
    ),
}
PASSWORD, STORED = next(iter(BETTER_AUTH_HASHES.items()))

hasher: PasswordHasher = ScryptHasher()


@pytest.mark.parametrize(
    ("password", "stored"),
    BETTER_AUTH_HASHES.items(),
    ids=["ascii", "unicode", "empty", "surrogate"],
)
async def test_verifies_better_auth_hashes(password: str, stored: str) -> None:
    assert await hasher.verify(password, stored)
    assert not await hasher.verify(password + "x", stored)


async def test_hash_has_the_better_auth_format(monkeypatch: pytest.MonkeyPatch) -> None:
    salt = STORED.split(":")[0]

    def token_hex(size: int) -> str:
        assert size == 16
        return salt

    monkeypatch.setattr("secrets.token_hex", token_hex)

    assert await hasher.hash(PASSWORD) == STORED


@pytest.mark.parametrize("password", ["samePassword123!", "x" * 10_000], ids=["short", "long"])
async def test_same_password_gets_different_hashes(password: str) -> None:
    first, second = await asyncio.gather(hasher.hash(password), hasher.hash(password))

    assert first != second
    assert await hasher.verify(password, first)
    assert await hasher.verify(password, second)


async def test_equivalent_unicode_matches() -> None:
    assert await hasher.verify("cafe\u0301", await hasher.hash("caf\u00e9"))


async def test_is_case_sensitive() -> None:
    assert not await hasher.verify(PASSWORD.upper(), STORED)


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "secret-value",
        STORED.replace(":", ""),
        STORED[:-2],
        STORED + "\n",
        STORED + ":00",
        STORED[STORED.index(":") :],
        STORED[:-1] + "g",
        "$2b$12$secret-value",
    ],
)
async def test_malformed_hash_is_rejected(
    stored: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    calls = _record_scrypt(monkeypatch)

    with caplog.at_level(logging.WARNING, logger="authwright"):
        assert not await hasher.verify(PASSWORD, stored)

    # The work is still done, so the response takes as long as for a wrong password.
    assert len(calls) == 1
    # The same text every time, so neither the hash nor the password can be in it.
    assert caplog.messages == ["A stored password hash is malformed, so the password was rejected."]


async def test_hashing_runs_outside_the_event_loop_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _record_scrypt(monkeypatch)

    await hasher.verify(PASSWORD, await hasher.hash(PASSWORD))

    assert len(calls) == 2
    assert threading.get_ident() not in calls


async def test_custom_hasher() -> None:
    class Reversed:
        async def hash(self, password: str) -> str:
            return password[::-1]

        async def verify(self, password: str, stored_hash: str) -> bool:
            return stored_hash == password[::-1]

    custom: PasswordHasher = Reversed()

    assert await custom.verify("abc", await custom.hash("abc"))


def _record_scrypt(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Record the thread of each scrypt call."""
    threads: list[int] = []
    scrypt = hashlib.scrypt

    def record(*args: Any, **kwargs: Any) -> bytes:
        threads.append(threading.get_ident())
        return scrypt(*args, **kwargs)

    monkeypatch.setattr("hashlib.scrypt", record)
    return threads
