# Profile and account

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

Each link works once. These also end every pending link:

- resetting or changing the password
- `POST /revoke-session`, `/revoke-sessions` or `/revoke-other-sessions`
- changing the address or deleting the account

Signing out does not. If you delete sessions or set passwords in your own code, delete the rows of the `verification` table whose `identifier` is `change-email:<user id>` too.

| Current address | `send_confirmation` | What happens |
| -- | -- | -- |
| Verified | Set | The current address agrees first, then the new one is verified |
| Verified | Not set | Only the new address is verified |
| Not verified | Either | Only the new address is verified |

**Set `send_confirmation`.** Without it, whoever holds a session can move the account to their own address.

The answer is the same when another account has the new address, and no email is sent.

## Deleting an account

Off by default. Turn it on, preferably with a confirmation by email:

```python
from authwright import AccountDeletionEmail, DeleteUser


async def send_verification(message: AccountDeletionEmail) -> None:
    await mailer.send(to=message.user.email, text=f"Delete your account: {message.url}")


auth = Auth(..., delete_user=DeleteUser(send_verification=send_verification))
```

```js
await client.deleteUser({ password, callbackURL: "/goodbye" });
```

| Setup | What `POST /delete-user` needs |
| -- | -- |
| With `send_verification` | A session. It sends a link, which works for one day, once, where the user is signed in |
| Without it | The password, or a session younger than `SessionOptions.fresh_age` (1 day) |

A password that is sent is always checked. **If `fresh_age` is zero, any session can delete the account without a password.**

The user, their accounts, sessions and pending tokens are deleted in one transaction. Your own tables are yours to clean up: use `ON DELETE CASCADE` on their foreign keys, or `before_delete`. Raising `APIError` there refuses the deletion. It can run again if the user retries, so write it so that running twice is safe.
