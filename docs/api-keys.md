# API keys

Scripts, command-line tools and MCP clients cannot keep a session cookie. A signed-in user creates a key for them, and they send it with each request.

The routes, fields and hashing follow the [API key plugin of better-auth](https://www.better-auth.com/docs/plugins/api-key).

## Turn them on

Add the table, then set `api_keys`:

```python
from datetime import timedelta

from authwright import ApiKeys, Auth, RateLimitRule
from authwright.sqlalchemy import ApiKeyMixin, SQLAlchemyAdapter


class ApiKeyTable(ApiKeyMixin, Base): ...


adapter = SQLAlchemyAdapter(..., api_key=ApiKeyTable)

auth = Auth(
    ...,
    api_keys=ApiKeys(
        default_prefix="myapp_",
        rate_limit=RateLimitRule(window=timedelta(minutes=1), max=100),
    ),
)
```

Create a database migration for the new `api_key` table.

| Option | Default | Meaning |
| -- | -- | -- |
| `default_prefix` | none | Put in front of every key, so that a leaked key can be recognized |
| `default_expires_in` | never | How long a key works when the client does not say |
| `rate_limit` | 10 requests a day | The limit a new key gets. `None` means no limit |
| `require_name` | `False` | Every key needs a name |

**Set `rate_limit` for your application.** The default is that of better-auth and is low.

## Protect a route

```python
from typing import Annotated

from fastapi import Depends

from authwright import ApiKeyUser, User
from authwright.fastapi import FastAPIAuth

fastapi_auth = FastAPIAuth(auth)
app.include_router(fastapi_auth.router)


@app.get("/api/v1/me")
async def me(current: Annotated[ApiKeyUser, Depends(fastapi_auth.require_api_key)]) -> User:
    return current.user
```

The client sends the key in one of two headers:

```bash
curl -H "Authorization: Bearer $API_KEY" http://localhost:8000/api/v1/me
```

```bash
curl -H "x-api-key: $API_KEY" http://localhost:8000/api/v1/me
```

The dependency answers 401 for a key that is wrong, expired, turned off or deleted, and 429 with `Retry-After` for a key over its limit. Each request counts once, so use the dependency once for a request.

Without FastAPI, call `await auth.get_api_key_user(request)`.

## Manage keys

A signed-in user manages their own keys. With the better-auth JavaScript client, add `apiKeyClient` from `@better-auth/api-key/client`.

| Route | Body or query | Notes |
| -- | -- | -- |
| `POST /api-key/create` | `name`, `expiresIn` (seconds, 1 to 365 days), `prefix` | Needs a fresh session. The answer holds `key`, **only this once** |
| `GET /api-key/list` | `limit`, `offset`, `sortBy`, `sortDirection` | `lastRequest` is when the key was last used |
| `GET /api-key/get` | `id` | |
| `POST /api-key/update` | `keyId`, `name`, `enabled`, `expiresIn` | Turning a key on or changing its expiry needs a fresh session |
| `POST /api-key/delete` | `keyId` | The key stops working at once |

A session is fresh for one day after sign-in, set with `SessionOptions(fresh_age=...)`.

## Rate limits

Each key is counted on its own. As in better-auth, the count starts over once a key has made no accepted request for a whole window. A key used without pause is stopped after `max` requests until it has waited that long.

Server code can change the limit of one key, for example for a paid plan:

```python
await auth.set_api_key_rate_limit(key_id, RateLimitRule(window=timedelta(minutes=1), max=1000))
```

## What a key can do

- A key works only on routes that use `require_api_key`. The routes of authwright do not accept it, so it cannot change the account or manage keys.
- Deleting a user deletes their keys.
- **Changing or resetting the password does not delete keys**, as in better-auth, so integrations keep working. After taking back an account, its owner should delete the keys they do not know.
- Expired keys stay in the list until the user deletes them.

## Storage

The database holds a SHA-256 hash of the key, its first six characters and its prefix. Keys are 64 random letters from the `secrets` module, after the prefix.
