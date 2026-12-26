# authwright v0.1 design

**Status:** Accepted. The models, database adapters, password hashing, session routes, email and password sign-in, and FastAPI integration are implemented. The rest is planned.

This document fixes the public API, the compatibility target and the internal boundaries for v0.1. The upstream reference is better-auth 1.7.32 at commit [`7c1e9f9`](https://github.com/better-auth/better-auth/tree/7c1e9f9e669d0637004d2711d5866a10ab3d9916).

## Decisions

1. The official better-auth JavaScript client must work against authwright for every route in v0.1.
2. The core does not import FastAPI or SQLAlchemy. Both are optional integrations.
3. Applications own their database models and migrations. authwright provides mixins.
4. Sessions are stored in the database and identified by a signed cookie. v0.1 has no JWT sessions.
5. Everything that touches the network or the database is async.

## What users write

### Models

```python
from sqlalchemy.orm import DeclarativeBase

from authwright.sqlalchemy import AccountMixin, SessionMixin, UserMixin, VerificationMixin


class Base(DeclarativeBase): ...


class User(UserMixin, Base): ...


class Session(SessionMixin, Base): ...


class Account(AccountMixin, Base): ...


class Verification(VerificationMixin, Base): ...
```

The models belong to the application's own metadata, so Alembic autogeneration and foreign keys to `user.id` work as usual. See [Using SQLAlchemy](sqlalchemy.md).

### Configuration

```python
from authwright import Auth, EmailPassword
from authwright.sqlalchemy import SQLAlchemyAdapter

auth = Auth(
    secret=settings.auth_secret,
    base_url="https://api.example.com",
    adapter=SQLAlchemyAdapter(
        session_factory,  # async_sessionmaker[AsyncSession]
        user=User,
        session=Session,
        account=Account,
        verification=Verification,
    ),
    email_password=EmailPassword(),
    trusted_origins=["https://app.example.com"],
)
```

Email and password sign-in is off unless `email_password` is set. Invalid configuration raises an error when `Auth` is created, not on the first request. `EmailPassword(hasher=...)` replaces the default scrypt hasher, see [Passwords](passwords.md).

Session lifetimes can be changed. These are the defaults:

```python
from datetime import timedelta

from authwright import Auth, SessionOptions

Auth(
    ...,
    session=SessionOptions(
        expires_in=timedelta(days=7),
        update_age=timedelta(days=1),
        fresh_age=timedelta(days=1),
    ),
)
```

`GET /list-sessions` requires a session created within `fresh_age`, because its response contains session tokens. `base_path` and `cookie_prefix` are also configurable.

### FastAPI

```python
from typing import Annotated

from fastapi import Depends, FastAPI

from authwright import AuthSession
from authwright.fastapi import FastAPIAuth

fastapi_auth = FastAPIAuth(auth)
CurrentSession = Annotated[AuthSession, Depends(fastapi_auth.require_session)]

app = FastAPI()
app.include_router(fastapi_auth.router)


@app.get("/me")
async def me(current: CurrentSession) -> dict[str, str]:
    return {"id": current.user.id, "email": current.user.email}
```

- `require_session` returns an `AuthSession` with `user` and `session`, or raises a 401 `HTTPException`.
- `optional_session` returns `None` when nobody is signed in.
- `current.user` contains the core fields only. To read custom columns, query the application's own model by `current.user.id`.

### JavaScript client

```ts
import { createAuthClient } from "better-auth/client";

const client = createAuthClient({ baseURL: "https://api.example.com" });
await client.signIn.email({ email, password });
```

A frontend on another origin also needs FastAPI's `CORSMiddleware` with that exact origin and `allow_credentials=True`.

## Architecture

```mermaid
flowchart TD
    client[Browser or better-auth client] --> fastapi[authwright.fastapi]
    fastapi --> core[authwright core]
    core --> adapter[Adapter protocol]
    adapter --> sqlalchemy[authwright.sqlalchemy]
    adapter --> memory[authwright.memory]
```

| Module | Responsibility | May import |
| -- | -- | -- |
| `authwright` | Configuration, endpoints, sessions, cookies, hashing, errors | Standard library, Pydantic and PyJWT |
| `authwright.fastapi` | Converts requests and responses, exposes the router and dependencies | Core, FastAPI |
| `authwright.sqlalchemy` | Model mixins and adapter | Core, SQLAlchemy |
| `authwright.memory` | Adapter for tests | Core |

FastAPI and SQLAlchemy are installed through extras: `authwright[fastapi,sqlalchemy]`.

### Request flow

The core works with its own small `AuthRequest` and `AuthResponse` types. `Auth.handle` answers the authentication routes, and `Auth.get_session` reads the session for the application's own routes. For each request to an authentication route, the core:

1. Applies the rate limit (M2)
2. Checks the origin and redirect URLs (M2)
3. Validates the body with Pydantic
4. Runs plugin `before` hooks (M4)
5. Runs the endpoint
6. Runs plugin `after` hooks (M4)
7. Serializes the result, cookies and errors

Validation happens in the core because FastAPI's own validation returns 422 with a `detail` field, which the better-auth client does not expect. The FastAPI router still registers each route separately so that it appears in the OpenAPI schema.

## Compatibility contract

| Item | Rule |
| -- | -- |
| Base path | `/api/auth` by default, configurable |
| JSON | camelCase keys, UTC dates in ISO 8601 with `Z` |
| Errors | `{"code": "...", "message": "..."}` with upstream codes and status codes |
| Validation errors | 400 with code `VALIDATION_ERROR` |
| No session | `GET /get-session` returns 200 with `null` |
| Cookie name | `better-auth.session_token`, with a `__Secure-` prefix on HTTPS. The prefix is configurable |
| Cookie value | `token.signature`, percent-encoded. The signature is the base64 HMAC-SHA256 of the token |
| Password hash | `salt:key` in hex, using scrypt with N=16384, r=16, p=1 and a 64-byte key |
| IDs and tokens | 32 random letters and digits |

**How it is tested:** M1 adds a CI job that runs the official JavaScript client against the sample app. Fixed cookies and hashes generated by better-auth are kept as test fixtures.

Database *values* are compatible. Column names are snake_case, as in the schema that better-auth generates for Drizzle. An application with a camelCase schema can override each column name in its model.

## Database adapter

The adapter is an async protocol based on upstream's `DBAdapter`:

| Method | Purpose |
| -- | -- |
| `create`, `find_one`, `find_many`, `count` | Basic access |
| `update`, `update_many`, `delete`, `delete_many` | Changes |
| `consume_one` | Atomically delete a row and return it |
| `increment_one` | Atomically increase a counter if a condition holds |
| `transaction` | Run several operations as one unit |

`consume_one` ensures a one-time token cannot be used twice by simultaneous requests. `increment_one` does the same for rate-limit counters. A find followed by a delete or update is not an acceptable implementation of either.

Endpoints do not call the adapter directly. They use an internal store that lowercases emails, checks expiry and applies plugin hooks.

The adapter opens its own database sessions. Creating a user therefore does not share a transaction with the application's request-scoped session.

## Sessions

- A session lasts 7 days. `GET /get-session` extends it when at least 1 day has passed since the last extension.
- `require_session` and `optional_session` only read. They never extend a session or set a cookie, because FastAPI drops cookies set in a dependency when the route returns its own `Response`.
- As a result, an application that never calls `/get-session` signs users out after 7 days. The JavaScript client calls it when its session state is used.
- Hashing runs in worker threads so that it does not block the event loop. At most 4 hashes run at once in each process, because each needs 32 MB.

## Security

- `secret` must have at least 32 characters.
- Cookies are `HttpOnly`, `SameSite=Lax` and `Secure` when `base_url` uses HTTPS.
- Password hashes and session tokens are never logged.
- Unknown emails and wrong passwords return the same error, and both hash the supplied password.
- Origin checks protect the authwright routes only. The application's own routes rely on `SameSite=Lax`, which does not stop requests from sibling subdomains. Applications add `require_trusted_origin` to such routes, as described in [Cross-site requests](cross-site-requests.md).

authwright must not be used in production before M2 is complete.

## Plugins

Plugins are implemented in M4. [API keys](api-keys.md) and [roles and bans](roles-and-bans.md) are built in until then. The core is structured for them now: built-in endpoints use the same `Endpoint` type that plugins will use.

| A plugin can provide | Upstream equivalent |
| -- | -- |
| A unique `id` | `id` |
| Endpoints | `endpoints` |
| Hooks before and after matching endpoints | `hooks.before`, `hooks.after` |
| Rate-limit rules | `rateLimit` |
| Error codes | `$ERROR_CODES` |
| Model requirements | `schema` |

Upstream plugins declare tables and a CLI generates them. In authwright, a plugin provides mixins that the application adds to its models, and `Auth` raises an error at startup if a required column is missing.

## Out of scope for v0.1

- JWT sessions, cookie cache and Redis storage
- Synchronous API
- Custom user fields in API requests and responses
- Secret rotation
- Frameworks other than FastAPI and ORMs other than SQLAlchemy

## Open questions

These do not block M1.

1. Should server-rendered applications get middleware that extends sessions automatically?
2. Should M4 ship `username` or `magic-link` as the reference plugin?
