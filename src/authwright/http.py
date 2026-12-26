"""The request and response types of the core.

Framework integrations convert to and from these types.
"""

import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AuthRequest:
    method: str
    path: str
    """The full decoded path, such as `/api/auth/get-session`."""
    # Headers and body can hold cookies and passwords, so they stay out of `repr`.
    headers: Mapping[str, str] = field(default_factory=dict[str, str], repr=False)
    """Names are case-insensitive. Join repeated `Cookie` headers with `; `."""
    query: Mapping[str, str] = field(default_factory=dict[str, str], repr=False)
    body: bytes = field(default=b"", repr=False)
    client_ip: str | None = None
    """The address of the client, not of a proxy in front of the server."""

    def __post_init__(self) -> None:
        headers = {name.lower(): value for name, value in self.headers.items()}
        object.__setattr__(self, "headers", headers)


@dataclass(frozen=True, slots=True)
class AuthResponse:
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]], repr=False)
    """`set-cookie` can appear several times and must not be merged."""
    body: bytes = field(default=b"", repr=False)
    background: tuple[Callable[[], Awaitable[None]], ...] = field(default=(), repr=False)
    """Work to do after sending the response, such as sending email."""

    async def run_background(self) -> None:
        """Run the background work. Integrations call this after they send the response."""
        for task in self.background:
            try:
                await task()
            except Exception:
                logger.exception("A task after the response failed")


class APIError(Exception):
    """An error that the client sees as `{"code": ..., "message": ...}`."""

    def __init__(
        self, status: int, code: str, message: str, *, retry_after: int | None = None
    ) -> None:
        super().__init__(message)
        self.retry_after = retry_after
        """Seconds until it is worth asking again."""
        self.status = status
        self.code = code
        self.message = message
