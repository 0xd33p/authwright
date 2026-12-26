# Roles and bans

Limit routes to administrators, and stop an abusive account at once. The fields and routes follow the [admin plugin of better-auth](https://www.better-auth.com/docs/plugins/admin). Added in 0.1.0a3.

## Turn them on

Use `AdminUserMixin` for the user table and set `admin`:

```python
from authwright import Admin, Auth
from authwright.sqlalchemy import AdminUserMixin


class User(AdminUserMixin, Base): ...


auth = Auth(..., admin=Admin())
```

Create a database migration for the columns `role`, `banned`, `ban_reason` and `ban_expires`. Existing users get `banned = false` and **no role**.

Only a model built on `AdminUserMixin` is read for these four columns. If your user table already has its own `role` or `banned` column and uses `UserMixin`, authwright ignores it.

| Option | Default | Meaning |
| -- | -- | -- |
| `roles` | `("user", "admin")` | Every role that a user can be given |
| `default_role` | `"user"` | The role of a new user |
| `admin_roles` | `("admin",)` | Roles that may use the `/admin` routes |

## The first administrator

Nobody is an administrator until server code says so:

```python
await auth.set_role(user_id, "admin")
```

## Protect a route

```python
from typing import Annotated

from fastapi import Depends

from authwright import AuthSession
from authwright.fastapi import FastAPIAuth

fastapi_auth = FastAPIAuth(auth)
app.include_router(fastapi_auth.router)


@app.get("/admin/reports")
async def reports(
    current: Annotated[AuthSession, Depends(fastapi_auth.require_role("admin"))],
) -> list[str]:
    return []
```

It answers 401 without a session and 403 without one of the roles. `user.has_role("admin")` does the same check in your code. `require_api_key` does not check roles. To limit a route that takes API keys, check `current.user.has_role(...)` in it.

## Ban a user

```python
from datetime import timedelta

await auth.ban_user(user_id, reason="spam", expires_in=timedelta(days=7))
await auth.unban_user(user_id)
```

Without `expires_in` the ban has no end. A banned user:

- is signed out of every session,
- cannot sign in, with a password or with Google. After a right password the answer is 403 `BANNED_USER`,
- has their API keys refused, until the ban ends. The keys are not deleted,
- loses a pending change of email address.

The other routes that need no session, such as password reset, still work. They do not sign the user in.

## Routes

With the better-auth JavaScript client, add `adminClient` from `better-auth/client/plugins`.

| Route | Body | Fresh session |
| -- | -- | -- |
| `POST /admin/ban-user` | `userId`, `banReason`, `banExpiresIn` (seconds) | No, so that abuse can be stopped at once |
| `POST /admin/unban-user` | `userId` | Yes |
| `POST /admin/set-role` | `userId`, `role` (one or a list) | Yes |

All three need a session with one of `admin_roles`. Nobody can ban themselves. Users cannot set their own role or ban state through any route.

**These routes do not check what kind of user is changed.** An administrator can ban another administrator or take away their role.
