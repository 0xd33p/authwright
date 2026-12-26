# Contributing

Code, documentation, commits and pull requests are written in English.

## Setup

Install [uv](https://docs.astral.sh/uv/), then run:

```bash
uv sync
```

## Checks

CI runs the same commands:

```bash
uv run ruff check
uv run ruff format --check
uv run pyright
uv run pytest
```

The PostgreSQL tests are skipped unless you point them at an empty database. **They delete its tables.**

```bash
docker run --rm -d -p 5432:5432 -e POSTGRES_PASSWORD=postgres postgres:17
```

```bash
AUTHWRIGHT_TEST_POSTGRESQL_URL=postgresql+asyncpg://postgres:postgres@localhost/postgres uv run pytest
```

CI also drives the [example application](examples/fastapi-app) with the official better-auth [JavaScript client](examples/js-client). It needs Node.js 22 or later.

**Every example in the README and the docs is run.** Python blocks are run and type checked by `tests/test_docs.py`, JavaScript blocks by the client test. Write them so that a reader can copy them: with their imports, and calling `Auth` `auth` and `FastAPIAuth` `fastapi_auth`. Objects that the application has already are defined in `tests/doc_examples.py`.

Maintainers publish releases as described in [docs/releasing.md](docs/releasing.md).

## Porting a feature

The reference is better-auth 1.7.32 at commit [`7c1e9f9`](https://github.com/better-auth/better-auth/tree/7c1e9f9e669d0637004d2711d5866a10ab3d9916).

1. Read the upstream `*.test.ts` file to learn the expected behavior.
2. Port the relevant cases to pytest.
3. Write idiomatic Python that passes them. Match behavior, not code structure.
4. Record any deliberate difference in `docs/differences.md`.

## Pull requests

- Keep each pull request to one change.
- Use a title such as `feat: add email sign-in` or `fix: reject expired sessions`. Maintainers add the Linear issue ID.
- Add a line to `CHANGELOG.md` when users will notice the change.
- Never include real secrets, tokens or user data, including in tests.
