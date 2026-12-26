"""Signed cookies in the format of better-auth."""

import base64
import hashlib
import hmac
import re
from datetime import timedelta
from urllib.parse import quote, unquote

_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f]")
_UNESCAPED = "!'()*"  # With letters, digits and "-._~", what encodeURIComponent keeps.


def parse_cookies(header: str) -> dict[str, str]:
    """Parse a `Cookie` header. Skip malformed pairs, and keep the first of each name."""
    cookies: dict[str, str] = {}
    for pair in header.split(";"):
        name, separator, value = pair.partition("=")
        name, value = name.strip(" \t"), value.strip(" \t")
        if not separator or name in cookies or not _NAME.fullmatch(name):
            continue
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        if not _CONTROL_CHARACTER.search(value):
            cookies[name] = unquote(value)
    return cookies


def sign(value: str, secret: str) -> str:
    return f"{value}.{_signature(value, secret)}"


def unsign(signed: str, secret: str) -> str | None:
    """Return the value, or `None` if the signature is missing or wrong."""
    value, _, signature = signed.rpartition(".")
    expected = _signature(value, secret)
    if value and hmac.compare_digest(signature.encode(), expected.encode()):
        return value
    return None


def _signature(value: str, secret: str) -> str:
    digest = hmac.digest(secret.encode(), value.encode(), hashlib.sha256)
    return base64.b64encode(digest).decode()


class CookieSettings:
    """Creates the `Set-Cookie` headers and reads signed cookies."""

    def __init__(self, *, secret: str, prefix: str, secure: bool, host_only: bool = False) -> None:
        if not _NAME.fullmatch(prefix):
            raise ValueError("cookie_prefix may only contain characters allowed in a cookie name")
        if host_only and not secure:
            raise ValueError("host_prefixed_cookies needs a base_url that uses https")
        self._secret = secret
        self._secure = secure
        # A browser takes a `__Host-` cookie only from the host itself, never from a sibling.
        marker = "__Host-" if host_only else "__Secure-" if secure else ""
        name_prefix = f"{marker}{prefix}"
        self.session_token = f"{name_prefix}.session_token"
        self.dont_remember = f"{name_prefix}.dont_remember"
        self.state = f"{name_prefix}.state"
        self.known_device = f"{name_prefix}.known_device"

    def read_signed(self, cookies: dict[str, str], name: str) -> str | None:
        signed = cookies.get(name)
        return unsign(signed, self._secret) if signed is not None else None

    def set_signed(self, name: str, value: str, *, max_age: timedelta | None) -> str:
        """Return a header value. Without `max_age`, the browser drops the cookie on exit."""
        return self._serialize(name, sign(value, self._secret), max_age)

    def expire(self, name: str) -> str:
        return self._serialize(name, "", timedelta(0))

    def _serialize(self, name: str, value: str, max_age: timedelta | None) -> str:
        parts = [f"{name}={quote(value, safe=_UNESCAPED)}"]
        if max_age is not None:
            parts.append(f"Max-Age={int(max_age.total_seconds())}")
        parts += ["Path=/", "HttpOnly"]
        if self._secure:
            parts.append("Secure")
        parts.append("SameSite=Lax")
        return "; ".join(parts)
