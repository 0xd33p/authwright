# authwright

Authentication for Python, ported from [better-auth](https://github.com/better-auth/better-auth), with first-class FastAPI support.

> [!WARNING]
> authwright is in early development. Email and password sign-in, email verification, password reset and account management work, but no release has been published yet. Do not use it in production yet. Behind a proxy, read [Rate limiting](docs/rate-limiting.md#behind-a-proxy).

authwright is an unofficial project. It is not affiliated with or endorsed by the better-auth team.

## Getting started

authwright is not on PyPI yet. To try it, run the [example application](examples/fastapi-app/README.md), or install it in your own project from GitHub:

```bash
pip install "authwright[fastapi,sqlalchemy] @ git+https://github.com/0xd33p/authwright"
```

Add your SQLAlchemy models as described in [Using SQLAlchemy](docs/sqlalchemy.md). If your frontend has another origin, read [Cross-site requests](docs/cross-site-requests.md). To verify addresses, read [Email verification](docs/email-verification.md). For forgotten and changed passwords, read [Passwords](docs/password-reset.md). For editing a profile, changing an address or deleting an account, read [Profile and account](docs/profile.md). Then mount the routes and protect your own:

```python
auth = FastAPIAuth(
    Auth(
        secret=os.environ["AUTHWRIGHT_SECRET"],
        base_url="http://localhost:8000",
        adapter=adapter,
        email_password=EmailPassword(),
    )
)
app.include_router(auth.router)


@app.get("/me")
async def me(current: Annotated[AuthSession, Depends(auth.require_session)]) -> User:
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

The port follows better-auth 1.7.32. The planned API is described in the [v0.1 design](docs/design.md). Deliberate differences are listed in [docs/differences.md](docs/differences.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Portions are derived from better-auth, copyright Bereket Engida.
