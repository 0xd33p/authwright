# Email verification

Users prove that they own their address by following a link. authwright does not send email: your application provides the function that does.

## Set it up

```python
from authwright import Auth, EmailPassword, EmailVerification, VerificationEmail


async def send_verification_email(message: VerificationEmail) -> None:
    await mailer.send(
        to=message.user.email,
        subject="Verify your address",
        text=f"Open this link: {message.url}\nIf you did not sign up, ignore this email.",
    )


auth = Auth(
    ...,
    email_password=EmailPassword(require_email_verification=True),
    email_verification=EmailVerification(
        send_verification_email=send_verification_email,
    ),
)
```

Never write `message.url` or `message.token` to a log: whoever has it can verify the address.

## Options

| Option | Default | What it does |
| -- | -- | -- |
| `send_on_sign_up` | Only when verification is required | Send a link after sign-up |
| `send_on_sign_in` | `False` | Send again when an unverified user tries to sign in |
| `auto_sign_in_after_verification` | `False` | Following the link also signs the browser in, once |
| `after_email_verification` | None | Called with the user after the address is verified |
| `expires_in` | 1 hour | How long a link works |

With `auto_sign_in_after_verification`, anyone who opens the link is signed in as that user. A person could send their own link to someone else, who would then use that account without noticing.

## Requiring verification

`EmailPassword(require_email_verification=True)` changes two routes:

* Sign-in with the right password answers 403 `EMAIL_NOT_VERIFIED` until the address is verified.
* Sign-up signs nobody in and returns `"token": null`. If the address is taken, the answer looks the same. Use `on_existing_user_sign_up` to tell the owner of the address.

## Routes

| Route | Purpose |
| -- | -- |
| `POST /send-verification-email` with `email` and optional `callbackURL` | Send a link again |
| `GET /verify-email?token=...&callbackURL=...` | The link in the email |

For a signed-out caller, the first route answers the same whether or not the account exists. A signed-in user can only ask for their own address.

The second route redirects to `callbackURL`, which must be a path or a [trusted origin](cross-site-requests.md). If the token is bad, it adds `error=TOKEN_EXPIRED`, `INVALID_TOKEN` or `USER_NOT_FOUND`.

The token is a signed JWT, as in better-auth. It is not stored, so it works until it expires, but it verifies an address only once. Links that change an address are different: they also need a record on the server, so they can be ended early. See [Profile and account](profile.md#a-new-email-address).

## When email is sent

Email goes out after the response, so a slow mail server does not slow requests down. A failure is logged and the user can ask again. The task runs in your server process and is lost if the process stops. For reliable delivery, put the message on a queue inside your function.

If you call `Auth.handle` yourself instead of using an integration, run `await response.run_background()` after sending the response.
