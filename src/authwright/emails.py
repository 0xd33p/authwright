"""Email addresses and the links sent to them."""

import re
from typing import Annotated
from urllib.parse import quote

from pydantic import AfterValidator
from pydantic_core import PydanticCustomError

# The rule better-auth uses, from Zod.
EMAIL_PATTERN = re.compile(
    r"(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]"
    r"@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}"
)


def _check_email(value: str) -> str:
    if not EMAIL_PATTERN.fullmatch(value):
        raise PydanticCustomError("email", "Invalid email address")
    return value


Email = Annotated[str, AfterValidator(_check_email)]


def encode_uri_component(value: str) -> str:
    """Encode like the JavaScript function of the same name."""
    return quote(value, safe="!'()*")
