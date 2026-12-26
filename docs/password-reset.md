# Forgotten and changed passwords

A user who forgot their password gets a link by email and sets a new one. authwright does not send email: your application provides the function that does.

## Set it up

```python
from authwright import Auth, EmailPassword, PasswordResetEmail


async def send_reset_password(message: PasswordResetEmail) -> None:
    await mailer.send(
        to=message.user.email,
        subject="Reset your password",
        text=f"Open this link: {message.url}\nIf you did not ask for it, ignore this email.",
    )


auth = Auth(
    ...,
    email_password=EmailPassword(
        send_reset_password=send_reset_password,
        revoke_sessions_on_password_reset=True,
    ),
)
```

Never write `message.url` or `message.token` to a log: whoever has it can take over the account.

## Options of `EmailPassword`

| Option | Default | What it does |
| -- | -- | -- |
| `send_reset_password` | None | Sends the link. Password reset is off without it |
| `reset_password_token_expires_in` | 1 hour | How long a link works |
| `revoke_sessions_on_password_reset` | `False` | Sign the user out everywhere after a reset. **Recommended** if someone else may know the old password |
| `on_password_reset` | None | Called with the user after the password changed |

## The flow

1. Your frontend calls `POST /request-password-reset` with `email` and `redirectTo`, the page where the user types a new password.
2. The user opens the link in the email, `GET /reset-password/{token}?callbackURL=...`. It redirects to your page with `?token=...`, or `?error=INVALID_TOKEN`.
3. Your page calls `POST /reset-password` with `token` and `newPassword`.

With the better-auth JavaScript client:

```js
await client.requestPasswordReset({ email, redirectTo: "/new-password" });
// On the /new-password page:
await client.resetPassword({ token, newPassword });
```

`redirectTo` must be a path or a [trusted origin](cross-site-requests.md). Always pass it: without it the link has nowhere to go.

The first call answers the same whether or not the account exists. A token works once. Asking twice gives two links, and each works until it is used or expires.

## Keep in mind

* The token is part of the link, so it can appear in the access logs of your server and proxy.
* Set `Referrer-Policy: no-referrer` on the page that receives the token, so that it does not leak to other sites.
* A reset does not verify the email address.

## Changing a known password

A signed-in user does not need email:

| Route | Purpose |
| -- | -- |
| `POST /change-password` with `currentPassword`, `newPassword` and optional `revokeOtherSessions` | Set a new password |
| `POST /verify-password` with `password` | Confirm the current one, for example before a sensitive action |

With `revokeOtherSessions: true`, every other device is signed out, this one gets a new session, and the response has its `token`.

```js
await client.changePassword({ currentPassword, newPassword, revokeOtherSessions: true });
```
