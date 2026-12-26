"""Requests to an OAuth provider. Needs httpx, so only providers import this."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import httpx

from authwright.social import ProviderError

_TIMEOUT = 10.0


@asynccontextmanager
async def open_client(given: httpx.AsyncClient | None) -> AsyncGenerator[httpx.AsyncClient]:
    """Use the application's client if it gave one, and leave it open."""
    if given is not None:
        yield given
        return
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        yield client


async def fetch_json(
    client: httpx.AsyncClient,
    provider: str,
    method: str,
    url: str,
    *,
    data: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
) -> object:
    """Return the decoded answer. Raise `ProviderError` for anything but a 200 with JSON."""
    try:
        # A redirect would take the secret or the token somewhere else.
        response = await client.request(
            method, url, data=data, headers=headers, follow_redirects=False
        )
        if response.status_code != 200:
            # The body is not logged, as it can echo the request.
            raise ProviderError(f"{provider} answered {response.status_code}")
        return response.json()
    except (httpx.HTTPError, ValueError) as error:
        raise ProviderError(f"Could not reach {provider}: {type(error).__name__}") from None


def text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None
