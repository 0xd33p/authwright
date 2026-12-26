# Linked accounts

A user can have several ways to sign in: a password, and accounts at social providers. These routes let them see and change that list. They follow [better-auth](https://www.better-auth.com/docs/concepts/users-accounts). Not yet released.

```ts
const { data: accounts } = await client.listAccounts();

// Add Google to the signed-in user. The browser goes to Google and comes back.
await client.linkSocial({ provider: "google", callbackURL: "/settings", errorCallbackURL: "/settings" });

// Remove it again. `id` is the one from `listAccounts`.
const google = accounts.find((account) => account.providerId === "google");
if (google) await client.unlinkAccount({ accountId: google.id });
```

| Route | What it needs |
| -- | -- |
| `GET /list-accounts` | A session |
| `POST /link-social` | A session from a recent sign-in (see `SessionOptions.fresh_age`) |
| `POST /unlink-account` | A session from a recent sign-in |

The list never contains password hashes or tokens.

## Linking

The account is added only if **all** of these hold when the browser comes back:

- it is the browser that started the link, still signed in as the same user,
- the provider says the email address is verified,
- that address is the one of the user,
- no other user has this account.

Otherwise the browser goes to `errorCallbackURL` with `error` set to `unable_to_link_account`, `email_does_not_match` or `account_already_linked_to_different_user`. A provider account with another email address cannot be linked.

## Unlinking

The last way to sign in cannot be removed. An account counts only if it works today: a password while `email_password` is set, or a provider that is configured. A user who removes their password can add one again with a [password reset](password-reset.md).

Two things to know:

- Open sessions stay. The user can end them with `revokeSessions`.
- A later sign-in with that provider, with the same verified email address, **links it again**. Unlinking tidies the list; it does not block the provider account.
