# Rate limiting

authwright limits how often one client can call each authentication route, and how often one account or email address can be tried, to slow down password guessing. It is on by default.

## Limits

| Routes | Requests | Window |
| -- | -- | -- |
| Paths that start with `/sign-in`, `/sign-up`, `/change-password` or `/change-email`, and `/verify-password`, `/delete-user` | 3 | 10 seconds |
| `/request-password-reset`, `/send-verification-email` | 3 | 60 seconds |
| Every other authentication route | 100 | 10 seconds |

Each client has a separate count for each route. The count starts over when one window has passed since the last **allowed** request, so a client that keeps a steady pace below the window keeps adding to it.

A request over the limit gets status 429, the header `X-Retry-After` with the seconds to wait, and this body:

```json
{"message": "Too many requests. Please try again later."}
```

A frontend on another origin can read the header only if CORS exposes it: `CORSMiddleware(..., expose_headers=["X-Retry-After"])`.

Your own routes are not limited.

## Limits per account and per recipient

The limits above count per client address. Someone with many addresses gets around them, so two more limits count per account and per email address. They were added in 0.1.0a3.

| What is counted | Limit | Option |
| -- | -- | -- |
| Wrong passwords for one account, from all addresses together | 10 in 15 minutes | `account` |
| Emails of one kind to one address | 5 in an hour | `recipient` |

```python
from datetime import timedelta

from authwright import RateLimitOptions, RateLimitRule

RateLimitOptions(
    account=RateLimitRule(window=timedelta(minutes=15), max=10),
    recipient=RateLimitRule(window=timedelta(hours=1), max=5),
)
```

`None` turns one of them off, and `enabled=False` turns off every limit.

### Passwords

Over the limit, `/sign-in/email` answers 429 even for the right password, with the headers `X-Retry-After` and `Retry-After`. Unknown addresses are counted the same way, so the answer does not reveal whether an account exists. Right passwords do not count. The routes that check the password of a signed-in user have a count of their own, so a stolen session cannot lock the owner out of signing in.

**The owner is not locked out on a browser they have used.** After a right password, the browser keeps a signed cookie, `better-auth.known_device`, for 180 days, and it is counted apart from everyone else. A new password makes older cookies useless.

Someone on a new browser, or a client that keeps no cookies, has to wait while an account is being guessed at. A password reset lets them in: it sets the cookie in the browser that used the link. Turn on password reset, or set `account=None` if that wait is not acceptable.

### Emails

Past the limit, no email is sent and the answer stays the same. Each kind is counted apart: verification, password reset, change of address, confirmation of a change, account deletion and "you already have an account". The newest link of a kind that did arrive still works until it expires.

Someone who floods an address can stop its owner from getting a new link for an hour. The owner already has the links that the flood sent.

### What is still not covered

- One password tried against many accounts. Only the limit per address slows that down, so put bot protection in front of sign-in if it matters to you.
- In memory, each process counts on its own. Use database storage to share the counts.
- Someone who can fill the memory of a process with made-up email addresses, at least 100,000 of them, pushes older counts out. Database storage keeps them.

## Behind a proxy

Clients are told apart by the address the ASGI server reports. authwright does not read `X-Forwarded-For` itself.

**Behind a reverse proxy or load balancer, configure the server to trust it.** Otherwise every user appears to come from the proxy and shares one count, so a few sign-ins block everyone else. With uvicorn:

```bash
uvicorn app:app --forwarded-allow-ips="10.0.0.5"
```

Replace the address with that of your proxy. Do not use `"*"` unless the server can only be reached through a proxy that **replaces** `X-Forwarded-For`. With `"*"`, uvicorn takes the first address in the header, which a client can make up if the proxy only appends to it.

IPv6 addresses in the same /64 network are counted together. Requests without a usable address share one count per route.

## Several processes

By default each process counts in its own memory, so with four workers a client gets up to four times the limit, and a restart forgets the counts. To share them, store them in the database. Add one model:

```python
from authwright.sqlalchemy import RateLimitMixin


class RateLimit(RateLimitMixin, Base):
    pass
```

Pass it to the adapter, turn on database storage, and create a migration:

```python
from authwright import Auth, RateLimitOptions
from authwright.sqlalchemy import SQLAlchemyAdapter

auth = Auth(
    ...,
    adapter=SQLAlchemyAdapter(..., rate_limit=RateLimit),
    rate_limit=RateLimitOptions(storage="database"),
)
```

Database storage adds one or more queries to every authentication request.

## Changing the limits

```python
from datetime import timedelta

from authwright import RateLimitOptions, RateLimitRule

RateLimitOptions(
    window=timedelta(seconds=10),  # for routes without a stricter limit
    max=100,
    rules={
        "/sign-in/email": RateLimitRule(window=timedelta(minutes=1), max=5),
        "/get-session": False,  # no limit
    },
)
```

Paths in `rules` are relative to `base_path`. `*` matches within one part of a path and `**` matches across parts. The first matching rule wins, and it replaces the default limit.

`RateLimitOptions(enabled=False)` turns rate limiting off, which is useful in your tests.
