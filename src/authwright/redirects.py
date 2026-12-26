"""Checks for addresses that clients ask to be sent to."""

import re
from urllib.parse import quote, unquote_plus

_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ENCODED_SEPARATOR = re.compile(r"%2f|%5c", re.IGNORECASE)


def is_safe_path(url: str) -> bool:
    """Tell whether an address stays on the current site."""
    # Browsers read "//" and "/\\" as the start of another host.
    if not url.startswith("/") or url.startswith("//") or "\\" in url:
        return False
    path = re.split(r"[?#]", url, maxsplit=1)[0]
    return not _CONTROL_CHARACTER.search(url) and not _ENCODED_SEPARATOR.search(path)


def add_query_parameter(url: str, name: str, value: str) -> str:
    """Add to the query of an address, which may already have one and a fragment."""
    address, hash_sign, fragment = url.partition("#")
    separator = "&" if "?" in address else "?"
    return f"{address}{separator}{quote(name)}={quote(value)}{hash_sign}{fragment}"


def set_query_parameter(url: str, name: str, value: str) -> str:
    """Like `add_query_parameter`, but replace parameters of the same name."""
    address, hash_sign, fragment = url.partition("#")
    path, _, query = address.partition("?")
    kept = [
        pair for pair in query.split("&") if pair and unquote_plus(pair.partition("=")[0]) != name
    ]
    rest = f"{path}?{'&'.join(kept)}" if kept else path
    return add_query_parameter(f"{rest}{hash_sign}{fragment}", name, value)


def to_location_header(url: str) -> str:
    """Escape what an HTTP header cannot contain. Leave the rest as it is."""
    return quote(url, safe="!#$%&'()*+,/:;=?@[]~")
