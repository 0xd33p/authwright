"""Password hashing compatible with better-auth."""

import asyncio
import hashlib
import hmac
import logging
import re
import secrets
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from typing import Protocol

logger = logging.getLogger(__name__)

_N = 16384
_R = 16
_P = 1
_KEY_BYTES = 64
_SALT_BYTES = 16

_STORED_HASH = re.compile(rf"([^:]+):([0-9a-f]{{{_KEY_BYTES * 2}}})")
_SURROGATE = re.compile("[\ud800-\udfff]")

# Each hash needs 32 MB, so a small pool of its own limits memory use and keeps
# sign-ins from filling the event loop's default pool. Node.js also uses 4 threads.
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="authwright-scrypt")


class PasswordHasher(Protocol):
    """Hashes and verifies passwords. Implement it to replace scrypt.

    Methods run on the event loop, so slow work belongs in a worker thread.
    """

    async def hash(self, password: str) -> str:
        """Return the value to store for a password."""
        ...

    async def verify(self, password: str, stored_hash: str) -> bool:
        """Return whether the password matches. Return False if the hash is malformed."""
        ...


class ScryptHasher:
    """The default hasher. It reads and writes the same hashes as better-auth."""

    async def hash(self, password: str) -> str:
        salt = secrets.token_hex(_SALT_BYTES)
        key = await _derive_key(password, salt)
        return f"{salt}:{key.hex()}"

    async def verify(self, password: str, stored_hash: str) -> bool:
        match = _STORED_HASH.fullmatch(stored_hash)
        if match is None:
            logger.warning("A stored password hash is malformed, so the password was rejected.")
            # Take as long as a real check, so timing does not reveal the account's state.
            await _derive_key(password, secrets.token_hex(_SALT_BYTES))
            return False
        salt, expected = match.groups()
        key = await _derive_key(password, salt)
        return hmac.compare_digest(key, bytes.fromhex(expected))


async def _derive_key(password: str, salt: str) -> bytes:
    return await asyncio.get_running_loop().run_in_executor(_executor, _scrypt, password, salt)


def _scrypt(password: str, salt: str) -> bytes:
    return hashlib.scrypt(
        _encode(unicodedata.normalize("NFKC", password)),
        # better-auth uses the hex text itself as the salt, not the bytes it stands for.
        salt=_encode(salt),
        n=_N,
        r=_R,
        p=_P,
        maxmem=128 * _N * _R * 2,
        dklen=_KEY_BYTES,
    )


def _encode(text: str) -> bytes:
    # JSON can contain lone surrogates. JavaScript encodes them as U+FFFD; Python raises.
    return _SURROGATE.sub("\ufffd", text).encode()
