# Cross-site requests

A browser sends your cookies with requests that other sites make it send. authwright refuses such requests to stop cross-site request forgery (CSRF).

## Trusted origins

The origin of `base_url` is always trusted. List other sites, such as a frontend on its own host:

```python
from authwright import Auth

auth = Auth(
    ...,
    trusted_origins=["https://app.example.com", "https://*.preview.example.com"],
)
```

| Entry | Trusts |
| -- | -- |
| `https://app.example.com` | That origin only |
| `https://*.example.com` | Every subdomain over HTTPS, not `example.com` itself |
| `*.example.com` | Every subdomain over HTTP and HTTPS |
| `http://localhost:*` | Every port on your machine, for development only |

Trust only sites you control. A trusted origin can act as your signed-in users and receive redirects.

This setting does not send CORS headers. A frontend on another origin also needs FastAPI's `CORSMiddleware` with `allow_credentials=True`.

## What is checked

| Request | Rule |
| -- | -- |
| Changes something and carries cookies | `Origin` or `Referer` must be trusted |
| Sign-up or sign-in from a browser | The same, even without cookies |
| `callbackURL` and other redirect fields | A path such as `/home`, or a URL on a trusted origin |

`GET`, `HEAD` and `OPTIONS` requests are not checked. Clients that are not browsers, such as `curl`, must send `Origin` when they send cookies.

## Your own routes

The checks above cover the authentication routes only. `SameSite=Lax` cookies do not stop requests from sibling subdomains, so add the check to routes that change data:

```python
from fastapi import Depends

from authwright.fastapi import FastAPIAuth

fastapi_auth = FastAPIAuth(auth)


@app.post("/things", dependencies=[Depends(fastapi_auth.require_trusted_origin)])
async def create_thing(): ...
```

It also checks WebSocket connections, which any site can open:

```python
from fastapi import WebSocket


@app.websocket("/live", dependencies=[Depends(fastapi_auth.require_trusted_origin)])
async def live(websocket: WebSocket): ...
```

## Other subdomains

A browser lets any subdomain set cookies for the whole domain. If you do not control every subdomain of your domain, such as `app.example.com` next to a site that someone else runs on `example.com` or `blog.example.com`, turn on host-prefixed cookies:

```python
auth = Auth(..., base_url="https://app.example.com", host_prefixed_cookies=True)
```

Every authwright cookie is then named `__Host-…`, which a browser accepts only from that exact host, over HTTPS. Without it, a sibling subdomain can put its own session cookie in your visitor's browser, and the visitor then acts in an account that is not theirs. Origin checks do not stop this.

- It is off by default, because better-auth uses the `__Secure-` names and changing them signs everyone out.
- It needs an `https` `base_url`, so keep it off in local development over `http`.
- Code that reads the cookie by name, such as `getSessionCookie` in a better-auth front end, has to look for the new name. The better-auth client does not read cookies.
- The cookie belongs to the host of the API. A page on another subdomain cannot read it.
