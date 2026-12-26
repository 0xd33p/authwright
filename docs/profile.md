# Profile and email address

## Name and picture

A signed-in user can call `POST /update-user` with `name`, `image` or both. Send `"image": null` to remove the picture. The address cannot be changed here.

```js
await client.updateUser({ name: "Ada Lovelace" });
```

## A new email address

Changing the address is off by default. It needs [email verification](email-verification.md), so that nobody can claim an address they do not own.

```python
from authwright import Auth, ChangeEmail, ChangeEmailConfirmation, EmailVerification


async def confirm_change(message: ChangeEmailConfirmation) -> None:
    await mailer.send(
        to=message.user.email,  # The current address.
        subject="Allow a new email address?",
        text=f"To move to {message.new_email}, open: {message.url}",
    )


auth = Auth(
    ...,
    email_verification=EmailVerification(send_verification_email=send_verification_email),
    change_email=ChangeEmail(send_confirmation=confirm_change),
)
```

```js
await client.changeEmail({ newEmail, callbackURL: "/settings" });
```

The address changes only when the link sent to the **new** address is opened.

| Current address | `send_confirmation` | What happens |
| -- | -- | -- |
| Verified | Set | The current address agrees first, then the new one is verified |
| Verified | Not set | Only the new address is verified |
| Not verified | Either | Only the new address is verified |

**Set `send_confirmation`.** Without it, whoever holds a session can move the account to their own address.

The answer is the same when another account has the new address, and no email is sent.
