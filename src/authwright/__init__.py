"""Unofficial Python port of better-auth."""

from importlib.metadata import version

from authwright.auth import Auth
from authwright.models import Account, AuthSession, Session, User, Verification
from authwright.options import (
    ChangeEmail,
    ChangeEmailConfirmation,
    EmailPassword,
    EmailVerification,
    PasswordResetEmail,
    RateLimitOptions,
    RateLimitRule,
    SessionOptions,
    VerificationEmail,
)
from authwright.passwords import PasswordHasher, ScryptHasher

__version__ = version("authwright")

__all__ = [
    "Account",
    "Auth",
    "AuthSession",
    "ChangeEmail",
    "ChangeEmailConfirmation",
    "EmailPassword",
    "EmailVerification",
    "PasswordHasher",
    "PasswordResetEmail",
    "RateLimitOptions",
    "RateLimitRule",
    "ScryptHasher",
    "Session",
    "SessionOptions",
    "User",
    "Verification",
    "VerificationEmail",
    "__version__",
]
