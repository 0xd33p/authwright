# authwright

Authentication for Python, ported from [better-auth](https://github.com/better-auth/better-auth), with first-class FastAPI support.

> [!WARNING]
> authwright is in early development. Email and password sign-in works, but CSRF protection and rate limiting are missing. Do not use it in production yet.

authwright is an unofficial project. It is not affiliated with or endorsed by the better-auth team.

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
