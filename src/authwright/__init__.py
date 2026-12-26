"""Standalone auth package for FastAPI, modeled on better-auth (unofficial)."""

from importlib.metadata import version

from authwright.auth import Auth
from authwright.models import (
    Account,
    ApiKey,
    ApiKeyUser,
    AuthSession,
    Session,
    User,
    Verification,
)
from authwright.options import (
    AccountDeletionEmail,
    Admin,
    ApiKeys,
    ChangeEmail,
    ChangeEmailConfirmation,
    DeleteUser,
    EmailPassword,
    EmailVerification,
    PasswordResetEmail,
    RateLimitOptions,
    RateLimitRule,
    SessionOptions,
    VerificationEmail,
)
from authwright.passwords import PasswordHasher, ScryptHasher
from authwright.social import SocialProvider

__version__ = version("authwright")

__all__ = [
    "Account",
    "AccountDeletionEmail",
    "Admin",
    "ApiKey",
    "ApiKeyUser",
    "ApiKeys",
    "Auth",
    "AuthSession",
    "ChangeEmail",
    "ChangeEmailConfirmation",
    "DeleteUser",
    "EmailPassword",
    "EmailVerification",
    "PasswordHasher",
    "PasswordResetEmail",
    "RateLimitOptions",
    "RateLimitRule",
    "ScryptHasher",
    "Session",
    "SessionOptions",
    "SocialProvider",
    "User",
    "Verification",
    "VerificationEmail",
    "__version__",
]
