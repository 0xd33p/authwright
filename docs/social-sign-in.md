# Sign-in with Google and GitHub

Both are tested against stand-ins, **not yet against the real services**. GitHub sign-in was added in 0.1.0a4.

## Set up Google

1. In the [Google Cloud console](https://console.cloud.google.com/apis/credentials), create an OAuth client of type **Web application**.
2. Add the redirect URI `{base_url}/api/auth/callback/google`, for example `http://localhost:8000/api/auth/callback/google`.
3. Install the extra: `authwright[google]`.
4. Pass the provider to `Auth`, with the client ID and secret from the environment:

```python
import os

from authwright import Auth
from authwright.google import Google

auth = Auth(
    ...,
    social_providers=[
        Google(
            client_id=os.environ["GOOGLE_CLIENT_ID"],
            client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
        )
    ],
)
```

From the browser, with the official client:

```ts
await authClient.signIn.social({
  provider: "google",
  callbackURL: "/dashboard",
  newUserCallbackURL: "/welcome",
  errorCallbackURL: "/sign-in",
});
```

Without `errorCallbackURL`, a failed sign-in ends at `/` of `base_url`. A frontend on another origin needs that origin in `trusted_origins`, and full URLs here.

## Set up GitHub

1. In [GitHub developer settings](https://github.com/settings/developers), create an **OAuth app**.
2. Set the authorization callback URL to `{base_url}/api/auth/callback/github`.
3. Install the extra: `authwright[github]`.
4. Pass the provider to `Auth`:

```python
from authwright.github import GitHub

auth = Auth(
    ...,
    social_providers=[
        GitHub(
            client_id=os.environ["GITHUB_CLIENT_ID"],
            client_secret=os.environ["GITHUB_CLIENT_SECRET"],
        )
    ],
)
```

A GitHub App works too. Give it read access to email addresses.

authwright uses the **primary** address of the GitHub account, and whether GitHub says it is verified. If GitHub does not list a primary address, the sign-in ends with `unable_to_get_user_info`.

## Which user is signed in

| Situation | Result |
| -- | -- |
| This Google or GitHub account has signed in before | The same user, even if its address or name changed |
| Nobody has the address, and the provider says it is verified | A new user |
| A user has the address, and both the provider and your database say it is verified | The account is linked to that user |
| A user has the address, but either side has not verified it | `error=account_not_linked` |
| Nobody has the address, and the provider does not say it is verified | `error=email_not_verified` |

A password account is linked only after its address was verified, so set up [email verification](email-verification.md) if users have both.

The link trusts the address. Two limits follow:

* If someone else chose the password of an account and the owner then verified the address, that password still works after the link. See [Accounts that someone else registered](email-verification.md#accounts-that-someone-else-registered).
* Google is sure who owns a `gmail.com` or Google Workspace address. For other domains it has checked the address once, and the owner can have changed since. `hosted_domain` allows only one Workspace domain.

A user who signed up with Google or GitHub has no password. A [password reset](password-reset.md) adds one.

## Options

`Google` takes all of these. `GitHub` takes `disable_sign_up`, `scopes` (asked for in addition to `read:user user:email`), `prompt` and `http_client`.

| Option | Meaning |
| -- | -- |
| `hosted_domain` | Only accounts of this Google Workspace domain, or of any with `*` |
| `disable_sign_up` | Sign in existing users only |
| `scopes` | Asked for in addition to `email profile openid` |
| `prompt` | For example `select_account` |
| `access_type` | `offline` asks Google for a refresh token |
| `http_client` | Your own `httpx.AsyncClient`, for a proxy or for tests |

## Stored tokens

The `account` table keeps the access token, refresh token and ID token from the provider, **not encrypted**, as better-auth does by default. Protect the database and its backups.

## Error codes

`errorCallbackURL` receives `error` with one of `state_mismatch`, `account_not_linked`, `email_not_verified`, `signup_disabled`, `unable_to_get_user_info`, `unable_to_link_account`, `no_code`, `oauth_provider_not_found`, `oauth_error`, `banned` (see [Roles and bans](roles-and-bans.md)), or the code that the provider sent, such as `access_denied`.

`state_mismatch` goes to `/`, because the address for errors is part of the lost state. A sign-in must be finished within 5 minutes, in the browser that started it.
