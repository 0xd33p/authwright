# Cross-site requests

A browser sends your cookies with requests that other sites make it send. authwright refuses such requests to stop cross-site request forgery (CSRF).

## Trusted origins

The origin of `base_url` is always trusted. List other sites, such as a frontend on its own host:

```python
Auth(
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
@app.post("/things", dependencies=[Depends(auth.require_trusted_origin)])
async def create_thing(): ...
```

It also checks WebSocket connections, which any site can open:

```python
@app.websocket("/live", dependencies=[Depends(auth.require_trusted_origin)])
async def live(websocket: WebSocket): ...
```
