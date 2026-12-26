"""Unofficial Python port of better-auth."""

from importlib.metadata import version

from authwright.models import Account, Session, User, Verification
from authwright.passwords import PasswordHasher, ScryptHasher

__version__ = version("authwright")

__all__ = [
    "Account",
    "PasswordHasher",
    "ScryptHasher",
    "Session",
    "User",
    "Verification",
    "__version__",
]
