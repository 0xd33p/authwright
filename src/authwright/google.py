"""Sign-in with Google. Install with `authwright[google]`."""

import asyncio
import time
from collections.abc import AsyncGenerator, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from urllib.parse import urlencode

import httpx
import jwt
from jwt.algorithms import has_crypto

from authwright.social import OAuthProfile, OAuthTokens, ProviderError

if not has_crypto:
    raise ImportError("Google sign-in needs the cryptography package: install authwright[google]")

_AUTHORIZATION_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_TOKEN_URL = "https://oauth2.googleapis.com/token"  # noqa: S105
_KEYS_URL = "https://www.googleapis.com/oauth2/v3/certs"
_ISSUERS = ["https://accounts.google.com", "accounts.google.com"]
_MAX_TOKEN_AGE = timedelta(hours=1)
_CLOCK_SKEW = timedelta(seconds=30)
_KEYS_LIFETIME = 3600.0
_TIMEOUT = 10.0


class Google:
    """Sign-in with Google.

    Register `{base_url}{base_path}/callback/google` as a redirect URI of the OAuth client.
    `hosted_domain` allows only accounts of one Google Workspace domain, or of any with `*`.
    `access_type="offline"` asks for a refresh token. `http_client` is for a proxy or tests.
    """

    id = "google"

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        scopes: Sequence[str] = (),
        prompt: str = "",
        access_type: str = "",
        hosted_domain: str = "",
        disable_sign_up: bool = False,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not client_id or not client_secret:
            raise ValueError("Google needs a client_id and a client_secret")
        self._client_id = client_id
        self._client_secret = client_secret
        self._scopes = tuple(scopes)
        self._prompt = prompt
        self._access_type = access_type
        self._hosted_domain = hosted_domain
        self.disable_sign_up = disable_sign_up
        self._http_client = http_client
        self._keys: dict[str, jwt.PyJWK] = {}
        self._keys_expire_at = 0.0
        self._keys_lock = asyncio.Lock()

    def authorization_url(
        self,
        *,
        state: str,
        code_challenge: str,
        nonce: str,
        redirect_uri: str,
        scopes: Sequence[str],
        login_hint: str,
    ) -> str:
        wanted = dict.fromkeys(("email", "profile", "openid", *self._scopes, *scopes))
        parameters = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(wanted),
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "nonce": nonce,
            "include_granted_scopes": "true",
        }
        optional = {
            "prompt": self._prompt,
            "access_type": self._access_type,
            "hd": self._hosted_domain,
            "login_hint": login_hint,
        }
        parameters |= {name: value for name, value in optional.items() if value}
        return f"{_AUTHORIZATION_URL}?{urlencode(parameters)}"

    async def exchange_code(
        self, *, code: str, code_verifier: str, nonce: str, redirect_uri: str
    ) -> tuple[OAuthTokens, OAuthProfile]:
        async with self._client() as client:
            answer = await _fetch_json(
                client,
                "POST",
                _TOKEN_URL,
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "code_verifier": code_verifier,
                    "redirect_uri": redirect_uri,
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                },
            )
            id_token = answer.get("id_token")
            if not isinstance(id_token, str):
                raise ProviderError("The answer has no ID token")
            claims = await self._verify(client, id_token, nonce)

        expires_in = answer.get("expires_in")
        tokens = OAuthTokens(
            access_token=_text(answer.get("access_token")),
            refresh_token=_text(answer.get("refresh_token")),
            id_token=id_token,
            access_token_expires_at=(
                datetime.now(UTC) + timedelta(seconds=expires_in)
                if isinstance(expires_in, int)
                else None
            ),
            # Stored with commas, as better-auth does.
            scope=",".join(str(answer.get("scope", "")).split()) or None,
        )
        return tokens, self._profile(claims)

    async def _verify(self, client: httpx.AsyncClient, id_token: str, nonce: str) -> dict[str, Any]:
        try:
            key_id = str(jwt.get_unverified_header(id_token).get("kid", ""))
            claims: dict[str, Any] = jwt.decode(  # pyright: ignore[reportUnknownMemberType]
                id_token,
                await self._key(client, key_id),
                algorithms=["RS256"],  # Never taken from the token.
                audience=self._client_id,
                issuer=_ISSUERS,
                leeway=_CLOCK_SKEW,
                options={"require": ["aud", "exp", "iat", "iss", "sub"]},
            )
        except jwt.PyJWTError as error:
            raise ProviderError(f"Invalid ID token: {type(error).__name__}") from None
        if time.time() - float(claims["iat"]) > (_MAX_TOKEN_AGE + _CLOCK_SKEW).total_seconds():
            raise ProviderError("The ID token is too old")
        if claims.get("nonce") != nonce:
            raise ProviderError("The ID token is for another sign-in")
        return claims

    async def _key(self, client: httpx.AsyncClient, key_id: str) -> jwt.PyJWK:
        async with self._keys_lock:
            if key_id not in self._keys or time.monotonic() >= self._keys_expire_at:
                answer = await _fetch_json(client, "GET", _KEYS_URL)
                try:
                    keys = jwt.PyJWKSet.from_dict(answer).keys
                except jwt.PyJWTError:
                    raise ProviderError("Could not read Google's keys") from None
                self._keys = {key.key_id: key for key in keys if key.key_id}
                self._keys_expire_at = time.monotonic() + _KEYS_LIFETIME
        if (key := self._keys.get(key_id)) is None:
            raise ProviderError("The ID token is signed with an unknown key")
        return key

    def _profile(self, claims: dict[str, Any]) -> OAuthProfile:
        # The `hd` sent to Google is only a hint, which the user can change. This is the check.
        if self._hosted_domain:
            domain = claims.get("hd")
            if not domain or self._hosted_domain not in ("*", domain):
                raise ProviderError("The account is not in the allowed domain")
        account_id, email = _text(claims.get("sub")), _text(claims.get("email"))
        if not account_id or not email:
            raise ProviderError("The ID token has no subject or email")
        verified = claims.get("email_verified")
        return OAuthProfile(
            account_id=account_id,
            email=email,
            email_verified=verified is True or verified == "true",
            name=_text(claims.get("name")) or "",
            image=_text(claims.get("picture")),
        )

    @asynccontextmanager
    async def _client(self) -> AsyncGenerator[httpx.AsyncClient]:
        if self._http_client is not None:
            yield self._http_client
            return
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            yield client


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


async def _fetch_json(
    client: httpx.AsyncClient, method: str, url: str, data: dict[str, str] | None = None
) -> dict[str, Any]:
    try:
        response = await client.request(method, url, data=data, follow_redirects=False)
        if response.status_code != 200:
            # The body is not logged, as it can echo the request.
            raise ProviderError(f"Google answered {response.status_code}")
        answer = response.json()
    except (httpx.HTTPError, ValueError) as error:
        raise ProviderError(f"Could not reach Google: {type(error).__name__}") from None
    if not isinstance(answer, dict):
        raise ProviderError("Google sent an unexpected answer")
    return cast("dict[str, Any]", answer)
