"""Unofficial Python port of better-auth."""

from importlib.metadata import version

from authwright.models import Account, Session, User, Verification

__version__ = version("authwright")

__all__ = ["Account", "Session", "User", "Verification", "__version__"]
