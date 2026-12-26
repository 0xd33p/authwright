"""Checks for addresses that clients ask to be sent to."""

import re
from urllib.parse import quote

_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ENCODED_SEPARATOR = re.compile(r"%2f|%5c", re.IGNORECASE)


def is_safe_path(url: str) -> bool:
    """Tell whether an address stays on the current site."""
    # Browsers read "//" and "/\\" as the start of another host.
    if not url.startswith("/") or url.startswith("//") or "\\" in url:
        return False
    path = re.split(r"[?#]", url, maxsplit=1)[0]
    return not _CONTROL_CHARACTER.search(url) and not _ENCODED_SEPARATOR.search(path)


def to_location_header(url: str) -> str:
    """Escape what an HTTP header cannot contain. Leave the rest as it is."""
    return quote(url, safe="!#$%&'()*+,/:;=?@[]~")
