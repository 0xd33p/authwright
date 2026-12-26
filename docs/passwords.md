# Passwords

authwright hashes passwords with scrypt, in the same format as better-auth. Hashes created by either library work in the other, so you can move an existing database without resetting passwords.

Each hash uses 32 MB of memory. At most 4 run at once in each process, and further sign-ins wait.

## Use your own hasher

Implement `PasswordHasher` to use another algorithm, or to accept hashes from a previous system. This example accepts existing bcrypt hashes and uses scrypt for new ones:

```python
import asyncio

import bcrypt

from authwright import ScryptHasher


class MigratingHasher:
    def __init__(self) -> None:
        self._scrypt = ScryptHasher()

    async def hash(self, password: str) -> str:
        return await self._scrypt.hash(password)

    async def verify(self, password: str, stored_hash: str) -> bool:
        if stored_hash.startswith("$2"):
            return await asyncio.to_thread(
                bcrypt.checkpw, password.encode()[:72], stored_hash.encode()
            )
        return await self._scrypt.verify(password, stored_hash)
```

Run slow work in a worker thread, as above. Otherwise it blocks every other request.

Then pass it to `Auth`:

```python
from authwright import Auth, EmailPassword

Auth(..., email_password=EmailPassword(hasher=MigratingHasher()))
```

## Malformed hashes

If a stored hash is not in the expected format, `ScryptHasher` rejects the password and logs a warning that contains neither the hash nor the password. The user sees the same error as for a wrong password. If the warning appears after a migration, you probably need a custom hasher.
