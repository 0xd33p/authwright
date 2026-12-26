# Example application

A FastAPI application with email and password sign-in, stored in SQLite.

> [!WARNING]
> authwright is not ready for production. Run this on your own machine only.
>
> Sign-up and sign-in allow 3 requests per 10 seconds. After that they answer 429. See [Rate limiting](../../docs/rate-limiting.md).

Run these commands from the root of the repository.

Install the dependencies:

```bash
uv sync
```

Create a secret for this terminal:

```bash
export AUTHWRIGHT_SECRET="$(openssl rand -base64 32)"
```

Start the application:

```bash
uv run uvicorn app:app --app-dir examples/fastapi-app
```

## Try it

Open a second terminal. These commands keep the session cookie in `cookies.txt`.

Sign up, which also signs you in:

```bash
curl -c cookies.txt -H 'Content-Type: application/json' -d '{"name":"Ada","email":"ada@example.com","password":"password123"}' http://localhost:8000/api/auth/sign-up/email
```

The application does not send email. It prints the verification link in the first terminal. Open that link to verify the address.

Call the protected route:

```bash
curl -b cookies.txt http://localhost:8000/me
```

Sign out. A request that carries cookies must say which site sends it, as browsers do with `Origin`:

```bash
curl -b cookies.txt -c cookies.txt -H 'Origin: http://localhost:8000' -H 'Content-Type: application/json' -d '{}' http://localhost:8000/api/auth/sign-out
```

The protected route now answers 401:

```bash
curl -i -b cookies.txt http://localhost:8000/me
```

Sign in again:

```bash
curl -c cookies.txt -H 'Content-Type: application/json' -d '{"email":"ada@example.com","password":"password123"}' http://localhost:8000/api/auth/sign-in/email
```

The application also prints password reset links. Ask for one with `POST /api/auth/request-password-reset`.

Interactive API documentation is at <http://localhost:8000/docs>. Open it with `localhost`, not `127.0.0.1`, so that it matches `BASE_URL`.

## Settings

| Variable | Default |
| -- | -- |
| `AUTHWRIGHT_SECRET` | None, required |
| `BASE_URL` | `http://localhost:8000` |
| `DATABASE_URL` | `sqlite+aiosqlite:///./authwright-example.db` |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | None. Both turn on [Google sign-in](../../docs/social-sign-in.md) |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | None. Both turn on [GitHub sign-in](../../docs/social-sign-in.md) |
