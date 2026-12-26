# Rate limiting

authwright limits how often one client can call each authentication route, to slow down password guessing. It is on by default.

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

## What is not covered

Limits count per client address, not per account or per recipient. Someone with many addresses can keep guessing the password of one account, or keep sending reset and verification emails to one person.

* Put a firewall or bot protection in front of sign-in if this matters to you.
* To limit email per recipient, check in your send function when you last wrote to that address, and drop the message if it was recently.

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
