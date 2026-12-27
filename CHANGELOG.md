# Changelog

Versions follow [PEP 440](https://peps.python.org/pep-0440/). Before 1.0, a release can change the API.

## 0.1.0a4 (2026-12-26)

Sign-in with GitHub and linked accounts. **Neither Google nor GitHub sign-in has been tried against the real service. Do not use this alpha in production yet.**

### Upgrading from 0.1.0a3

- No database change
- `/list-accounts`, `/link-social` and `/unlink-account` are now served by every app. Linking and unlinking need a session from a recent sign-in
- GitHub sign-in is off until you add `GitHub` to `social_providers` and install the `github` extra

### Added

- Sign-in with GitHub: `authwright[github]`, see [Sign-in with Google and GitHub](https://github.com/0xd33p/authwright/blob/main/docs/social-sign-in.md). It has not been tried against real GitHub
- List, link and unlink the ways a user signs in: `/list-accounts`, `/link-social` and `/unlink-account`, see [Linked accounts](https://github.com/0xd33p/authwright/blob/main/docs/accounts.md)

## 0.1.0a3 (2026-12-26)

Roles and bans, limits per account, and `__Host-` cookies. **Sign-in with Google has still not been tried against real Google. Do not use this alpha in production yet.**

### Added

- Roles and bans: `Admin`, `AdminUserMixin`, `ban_user`, `set_role`, `require_role` and three `/admin` routes, see [Roles and bans](https://github.com/0xd33p/authwright/blob/main/docs/roles-and-bans.md)
- `FastAPIAuth.auth` returns the wrapped `Auth`. The API key guide of 0.1.0a2 used it before it existed
- `Auth(host_prefixed_cookies=True)` names the cookies `__Host-`, so that other subdomains cannot set them. Recommended if you do not control every subdomain. Turning it on signs everyone out. See [Other subdomains](https://github.com/0xd33p/authwright/blob/main/docs/cross-site-requests.md#other-subdomains)

### Changed

- **Wrong passwords are limited per account too**, 10 in 15 minutes, and emails per recipient, 5 of one kind an hour. A browser that has used the password is counted apart, so its owner is not locked out. See [Rate limiting](https://github.com/0xd33p/authwright/blob/main/docs/rate-limiting.md#limits-per-account-and-per-recipient)
- Sign-in, sign-up and password changes set one more cookie, `known_device`

### Upgrading from 0.1.0a2

- The new limits per account and recipient are on wherever rate limiting is on
- A browser that signs in gets one more cookie, `known_device`
- Roles and bans are off until you set `admin`. Turning them on needs `AdminUserMixin` and a migration for `role`, `banned`, `ban_reason` and `ban_expires`. Existing users get no role
- Turning on `host_prefixed_cookies` signs everyone out

## 0.1.0a2 (2026-12-26)

**Sign-in with Google has not been tried against real Google.** It is tested against a stand-in that signs tokens the same way. Try it with your own OAuth client before you rely on it. **Do not use this alpha in production yet.**

### Added

- API keys for scripts and other programs: `ApiKeys`, the `/api-key/*` routes and `require_api_key`, see [API keys](https://github.com/0xd33p/authwright/blob/main/docs/api-keys.md). Needs a new `api_key` table
- Sign-in with Google, with account linking by verified email address: `authwright[google]`, see [Sign-in with Google](https://github.com/0xd33p/authwright/blob/main/docs/social-sign-in.md)

### Upgrading from 0.1.0a1

- API keys are off until you set `api_keys`. Turning them on needs a migration for the new `api_key` table
- The default limit of a new API key is 10 requests a day, as in better-auth. Set `rate_limit` for your application

## 0.1.0a1 (2026-12-26)

The first alpha. It follows better-auth 1.7.32. **Do not use it in production yet.**

### Features

- Sign-up, sign-in and sign-out with email and password
- Database sessions in signed cookies, with listing and revocation
- Email verification, password reset and password change
- Profile changes, email change and account deletion
- FastAPI routes and dependencies, and SQLAlchemy model mixins for your own tables
- Works with the official better-auth JavaScript client

### Protections on by default

- Origin checks against cross-site requests
- Rate limits, stricter on routes that check a password or send email
- Email-change links work once, and end when the password changes or sessions are revoked
- Passwords hashed with scrypt, in the format better-auth uses
- Request bodies up to 64 KiB, and length limits on stored text

### Not included

- Social sign-in (Google, GitHub) and plugins
- Sending email: your application provides the functions that send it
- Database migrations: use your own tool, such as Alembic

Differences from better-auth are listed in [docs/differences.md](https://github.com/0xd33p/authwright/blob/main/docs/differences.md).
