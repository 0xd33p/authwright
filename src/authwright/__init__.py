"""Unofficial Python port of better-auth."""

from importlib.metadata import version

from authwright.auth import Auth
from authwright.models import Account, AuthSession, Session, User, Verification
from authwright.options import EmailPassword, RateLimitOptions, RateLimitRule, SessionOptions
from authwright.passwords import PasswordHasher, ScryptHasher

__version__ = version("authwright")

__all__ = [
    "Account",
    "Auth",
    "AuthSession",
    "EmailPassword",
    "PasswordHasher",
    "RateLimitOptions",
    "RateLimitRule",
    "ScryptHasher",
    "Session",
    "SessionOptions",
    "User",
    "Verification",
    "__version__",
]
