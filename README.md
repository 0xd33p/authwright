# authwright

authwright is a standalone auth package for FastAPI: add it to your app instead of writing auth yourself.

- **Built in:** email and password, sessions, email verification, password reset, account management, CSRF protection and rate limiting.
- **Yours:** it runs inside your app and keeps users in your own database. No Node server or external auth service.
- **Familiar:** modeled on [better-auth](https://github.com/better-auth/better-auth), so the official better-auth JavaScript client works with it.

> [!WARNING]
> Unofficial and in alpha. Sign-in with Google and GitHub has not been tried against the real services yet. Plugins are not there yet. Do not use it in production yet, and expect the API to change between releases.

authwright is not affiliated with or endorsed by the better-auth team.

## Getting started

authwright needs Python 3.11 or later. Install the latest alpha from PyPI, and add `google` to the extras for Google sign-in:

```bash
pip install "authwright[fastapi,sqlalchemy]==0.1.0a3"
```

To install the newest unreleased code, use GitHub:

```bash
pip install "authwright[fastapi,sqlalchemy] @ git+https://github.com/0xd33p/authwright"
```

Then:

1. Add your SQLAlchemy models as described in [Using SQLAlchemy](https://github.com/0xd33p/authwright/blob/main/docs/sqlalchemy.md)
2. Mount the routes and protect your own, as below. The [example application](https://github.com/0xd33p/authwright/blob/main/examples/fastapi-app/README.md) is a complete version
3. Behind a proxy, read [Rate limiting](https://github.com/0xd33p/authwright/blob/main/docs/rate-limiting.md#behind-a-proxy). If your frontend has another origin, read [Cross-site requests](https://github.com/0xd33p/authwright/blob/main/docs/cross-site-requests.md)

More guides: [Email verification](https://github.com/0xd33p/authwright/blob/main/docs/email-verification.md), [Passwords](https://github.com/0xd33p/authwright/blob/main/docs/password-reset.md), [Profile and account](https://github.com/0xd33p/authwright/blob/main/docs/profile.md), [Sign-in with Google and GitHub](https://github.com/0xd33p/authwright/blob/main/docs/social-sign-in.md) (GitHub is not yet released), [API keys](https://github.com/0xd33p/authwright/blob/main/docs/api-keys.md), [Roles and bans](https://github.com/0xd33p/authwright/blob/main/docs/roles-and-bans.md) and [Linked accounts](https://github.com/0xd33p/authwright/blob/main/docs/accounts.md) (not yet released).

```python
import os
from typing import Annotated

from fastapi import Depends, FastAPI

from authwright import Auth, AuthSession, EmailPassword, User
from authwright.fastapi import FastAPIAuth

app = FastAPI()
auth = Auth(
    secret=os.environ["AUTHWRIGHT_SECRET"],
    base_url="http://localhost:8000",
    adapter=adapter,
    email_password=EmailPassword(),
)
fastapi_auth = FastAPIAuth(auth)
app.include_router(fastapi_auth.router)


@app.get("/me")
async def me(current: Annotated[AuthSession, Depends(fastapi_auth.require_session)]) -> User:
    return current.user
```

## Goals

- Match better-auth's routes, JSON responses, cookies and database fields.
- Feel natural in Python: typed, async and easy to use with FastAPI.
- Rely on established cryptography, never custom algorithms.

## Roadmap to v0.1

1. **Foundation:** tooling, CI and design
2. **Email and password:** users, sessions, sign-up, sign-in and sign-out
3. **Account security:** email verification, password reset, CSRF protection and rate limiting
4. **Social sign-in:** Google and GitHub
5. **Plugins and release:** plugin system, documentation and PyPI

The port follows better-auth 1.7.32. The planned API is described in the [v0.1 design](https://github.com/0xd33p/authwright/blob/main/docs/design.md). Deliberate differences are listed in [docs/differences.md](https://github.com/0xd33p/authwright/blob/main/docs/differences.md).

## Contributing

See [CONTRIBUTING.md](https://github.com/0xd33p/authwright/blob/main/CONTRIBUTING.md). To report a vulnerability, follow [SECURITY.md](https://github.com/0xd33p/authwright/blob/main/SECURITY.md).

## License

[MIT](https://github.com/0xd33p/authwright/blob/main/LICENSE). Portions are derived from better-auth, copyright Bereket Engida.
