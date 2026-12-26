"""Sign-in with GitHub. Install with `authwright[github]`."""

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import cast
from urllib.parse import urlencode

import httpx

from authwright._oauth_http import fetch_json, open_client, text
from authwright.social import OAuthProfile, OAuthTokens, ProviderError

_AUTHORIZATION_URL = "https://github.com/login/oauth/authorize"
_TOKEN_URL = "https://github.com/login/oauth/access_token"  # noqa: S105
_USER_URL = "https://api.github.com/user"
_EMAILS_URL = "https://api.github.com/user/emails?per_page=100"


class GitHub:
    """Sign-in with GitHub.

    Register `{base_url}{base_path}/callback/github` as the callback URL of the OAuth app.
    A GitHub App also needs read access to email addresses. `http_client` is for a proxy
    or tests.
    """

    id = "github"

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        scopes: Sequence[str] = (),
        prompt: str = "",
        disable_sign_up: bool = False,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not client_id or not client_secret:
            raise ValueError("GitHub needs a client_id and a client_secret")
        self._client_id = client_id
        self._client_secret = client_secret
        self._scopes = tuple(scopes)
        self._prompt = prompt
        self.disable_sign_up = disable_sign_up
        self._http_client = http_client

    def authorization_url(
        self,
        *,
        state: str,
        code_challenge: str,
        nonce: str,  # GitHub has no ID token to put it in.
        redirect_uri: str,
        scopes: Sequence[str],
        login_hint: str,
    ) -> str:
        wanted = dict.fromkeys(("read:user", "user:email", *self._scopes, *scopes))
        parameters = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(wanted),
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        optional = {"prompt": self._prompt, "login_hint": login_hint}
        parameters |= {name: value for name, value in optional.items() if value}
        return f"{_AUTHORIZATION_URL}?{urlencode(parameters)}"

    async def exchange_code(
        self, *, code: str, code_verifier: str, nonce: str, redirect_uri: str
    ) -> tuple[OAuthTokens, OAuthProfile]:
        async with open_client(self._http_client) as client:
            answer = _object(
                await fetch_json(
                    client,
                    "GitHub",
                    "POST",
                    _TOKEN_URL,
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "code_verifier": code_verifier,
                        "redirect_uri": redirect_uri,
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                    },
                    headers={"accept": "application/json"},
                )
            )
            # GitHub reports a refused code with status 200.
            access_token = text(answer.get("access_token"))
            if "error" in answer or access_token is None:
                raise ProviderError("GitHub refused the code")
            headers = {
                "accept": "application/vnd.github+json",
                "authorization": f"Bearer {access_token}",
                "user-agent": "authwright",  # GitHub refuses requests without one.
            }
            user = _object(await fetch_json(client, "GitHub", "GET", _USER_URL, headers=headers))
            emails = await fetch_json(client, "GitHub", "GET", _EMAILS_URL, headers=headers)

        expires_in = answer.get("expires_in")
        tokens = OAuthTokens(
            access_token=access_token,
            refresh_token=text(answer.get("refresh_token")),
            access_token_expires_at=(
                datetime.now(UTC) + timedelta(seconds=expires_in)
                if isinstance(expires_in, int)
                else None
            ),
            scope=",".join(str(answer.get("scope", "")).replace(",", " ").split()) or None,
        )
        return tokens, _profile(user, emails)


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ProviderError("GitHub sent an unexpected answer")
    return cast("dict[str, object]", value)


def _profile(user: dict[str, object], emails: object) -> OAuthProfile:
    # The number never changes. The login name can, and someone else can then take it.
    account_id = user.get("id")
    if type(account_id) is not int:
        raise ProviderError("GitHub sent no user ID")
    if not isinstance(emails, list):
        raise ProviderError("GitHub sent no email addresses")
    # The primary address of the list, not the public one of the profile: only the list
    # says whether an address is verified.
    for entry in cast("list[object]", emails):
        found = _object(entry)
        email = text(found.get("email"))
        if found.get("primary") is True and email:
            return OAuthProfile(
                account_id=str(account_id),
                email=email,
                email_verified=found.get("verified") is True,
                name=text(user.get("name")) or text(user.get("login")) or "",
                image=text(user.get("avatar_url")),
            )
    raise ProviderError("The GitHub account has no primary email address")
