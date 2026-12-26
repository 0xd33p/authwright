"""Which other sites may send requests, and where clients may be sent.

This protects against cross-site request forgery and open redirects.
"""

import ipaddress
import logging
import re
from collections.abc import Sequence
from typing import cast

from authwright.http import APIError, AuthRequest
from authwright.redirects import is_safe_path

logger = logging.getLogger(__name__)

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Only addresses that Python and browsers read the same way. Python's parser alone would accept
# some where a browser finds another host, such as "https://evil.example\@good.example".
_WEB_URL = re.compile(
    r"(?P<scheme>https?)://"
    r"(?P<host>[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?|\[[0-9a-f:.]+\])"
    r"(?::(?P<port>[0-9]{1,5}))?"
    r"(?:[/?#][^\\\x00-\x20\x7f-\x9f]*)?",
    re.IGNORECASE,
)
_HOST_PATTERN = re.compile(r"[a-z0-9_.*?-]+(?::[0-9*?]+)?", re.IGNORECASE)
_DEFAULT_PORTS = {"http": 80, "https": 443}
_REDIRECT_FIELDS = (
    ("callbackURL", "INVALID_CALLBACK_URL", "Invalid callbackURL"),
    ("redirectTo", "INVALID_REDIRECT_URL", "Invalid redirectURL"),
    ("errorCallbackURL", "INVALID_ERROR_CALLBACK_URL", "Invalid errorCallbackURL"),
    ("newUserCallbackURL", "INVALID_NEW_USER_CALLBACK_URL", "Invalid newUserCallbackURL"),
)


def _origin_of(url: str) -> tuple[str, str] | None:
    """Return the origin and the host with its port, as a browser would write them."""
    match = _WEB_URL.fullmatch(url)
    if match is None:
        return None
    scheme, host = match["scheme"].lower(), match["host"].lower()
    if match["port"] is not None:
        port = int(match["port"])
        if port > 65535:
            return None
        if port != _DEFAULT_PORTS[scheme]:
            host = f"{host}:{port}"
    return f"{scheme}://{host}", host


def _wildcard(pattern: str) -> re.Pattern[str]:
    expression = re.escape(pattern).replace(r"\*", r"[^/\\]*").replace(r"\?", r"[^/\\]")
    return re.compile(expression)


class _Pattern:
    """One trusted origin: exact, or with `*` and `?` in the host."""

    def __init__(self, value: str) -> None:
        text = value.strip().lower().removesuffix("/")
        self.has_wildcard = "*" in text or "?" in text
        scheme, separator, rest = text.partition("://")
        if not separator:
            # A host alone matches both schemes, but only with a wildcard, as in better-auth.
            valid = self.has_wildcard and _HOST_PATTERN.fullmatch(text) is not None
            self.full_origin = False
        else:
            valid = scheme in _DEFAULT_PORTS and _HOST_PATTERN.fullmatch(rest) is not None
            self.full_origin = True
            if not self.has_wildcard:
                # An IPv6 address is fine here. A path, query or fragment is not.
                found = None if set("/?#") & set(rest) else _origin_of(text)
                valid = found is not None
                text = found[0] if found else text
        if not valid:
            raise ValueError(
                f"Invalid trusted origin {value!r}. Use an origin such as https://app.example.com,"
                " or a pattern such as https://*.example.com"
            )
        self.text = text
        self.regex = _wildcard(text)
        # A wildcard made of digits must only match real IPv4 addresses, not names like 10.evil.
        host = (rest if separator else text).partition(":")[0]
        self.ip_only = self.has_wildcard and re.fullmatch(r"(?=.*[0-9])[0-9*?.]+", host) is not None

    def matches(self, origin: str, host: str) -> bool:
        if not self.regex.fullmatch(origin if self.full_origin else host):
            return False
        if self.ip_only:
            try:
                ipaddress.IPv4Address(host.partition(":")[0])
            except ValueError:
                return False
        return True


class TrustedOrigins:
    """The origin of the API itself and the ones the application adds."""

    def __init__(self, base_url: str, trusted: Sequence[str] = ()) -> None:
        if isinstance(trusted, str):
            raise ValueError("trusted_origins must be a list, not a string")
        base = _origin_of(base_url)
        if base is None:
            raise ValueError("base_url must use an ASCII host name")
        self.base_origin = base[0]
        self._patterns = [_Pattern(value) for value in (self.base_origin, *trusted)]

    def trusts(self, url: str) -> bool:
        """Tell whether a full URL belongs to a trusted origin."""
        found = _origin_of(url)
        return found is not None and any(pattern.matches(*found) for pattern in self._patterns)

    def check_request(self, request: AuthRequest) -> None:
        """Refuse a change that carries cookies and comes from another site."""
        if request.method not in SAFE_METHODS and "cookie" in request.headers:
            self._check_source(request)

    def check_sign_in_request(self, request: AuthRequest) -> None:
        """Also refuse signing a browser in from another site, before it has any cookie.

        Otherwise an attacker could sign a visitor in to the attacker's account.
        """
        if "cookie" in request.headers:
            return self._check_source(request)
        headers = request.headers
        site, mode, dest = (headers.get(f"sec-fetch-{name}", "") for name in _FETCH_METADATA)
        if site.strip() or mode.strip() or dest.strip():
            if site == "cross-site" and mode == "navigate":
                raise APIError(
                    403,
                    "CROSS_SITE_NAVIGATION_LOGIN_BLOCKED",
                    "Cross-site navigation login blocked."
                    " This request appears to be a CSRF attack.",
                )
            return self._check_source(request)
        # Not from a browser, which always says where a request comes from.
        if headers.get("origin") or headers.get("referer"):
            self._check_source(request)

    def _check_source(self, request: AuthRequest) -> None:
        headers = request.headers
        source = headers.get("origin") or headers.get("referer") or ""
        if headers.get("origin") == "null" and headers.get("sec-fetch-site") == "same-origin":
            source = self.base_origin
        if not source or source == "null":
            raise APIError(403, "MISSING_OR_NULL_ORIGIN", "Missing or null Origin")
        if not self.trusts(source):
            found = _origin_of(source)
            logger.warning("Refused a request from %r", found[0] if found else "an invalid origin")
            raise APIError(403, "INVALID_ORIGIN", "Invalid origin")

    def check_redirects(self, request: AuthRequest, body: object) -> None:
        """Allow only paths on the current site and URLs on trusted origins."""
        fields = cast("dict[str, object]", body) if isinstance(body, dict) else {}
        for name, code, message in _REDIRECT_FIELDS:
            url = fields.get(name)
            if not url and name == "callbackURL":
                url = request.query.get(name)
            if not url:
                continue
            if not isinstance(url, str):
                raise APIError(400, "VALIDATION_ERROR", f"[body.{name}] Input should be a string")
            if not (is_safe_path(url) if url.startswith("/") else self.trusts(url)):
                raise APIError(403, code, message)


_FETCH_METADATA = ("site", "mode", "dest")
