import secrets
import string

_ALPHABET = string.ascii_letters + string.digits


def generate_id(length: int = 32, alphabet: str = _ALPHABET) -> str:
    """Return a random string that is safe to use as an ID or a secret token."""
    return "".join(secrets.choice(alphabet) for _ in range(length))
