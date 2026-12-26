"""A small FastAPI application that uses authwright with SQLAlchemy.

See README.md in this directory for how to run it.
"""

import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import Depends, FastAPI
from sqlalchemy import event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from authwright import (
    Admin,
    ApiKeys,
    ApiKeyUser,
    Auth,
    AuthSession,
    ChangeEmail,
    DeleteUser,
    EmailPassword,
    EmailVerification,
    PasswordResetEmail,
    SocialProvider,
    User,
    VerificationEmail,
)
from authwright.fastapi import FastAPIAuth
from authwright.github import GitHub
from authwright.google import Google
from authwright.sqlalchemy import (
    AccountMixin,
    AdminUserMixin,
    ApiKeyMixin,
    SessionMixin,
    SQLAlchemyAdapter,
    VerificationMixin,
)


class Base(DeclarativeBase): ...


class UserTable(AdminUserMixin, Base): ...


class SessionTable(SessionMixin, Base): ...


class AccountTable(AccountMixin, Base): ...


class VerificationTable(VerificationMixin, Base): ...


class ApiKeyTable(ApiKeyMixin, Base): ...


engine = create_async_engine(
    os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///./authwright-example.db")
)

if engine.dialect.name == "sqlite":

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection: Any, _: Any) -> None:
        connection.execute("PRAGMA foreign_keys = ON")


async def send_verification_email(message: VerificationEmail) -> None:
    # A real application sends this by email, and never writes the link to a log.
    print(f"Verify {message.user.email}: {message.url}", flush=True)


async def send_reset_password(message: PasswordResetEmail) -> None:
    print(f"Reset the password of {message.user.email}: {message.url}", flush=True)


# Each social sign-in is on when its OAuth client is configured.
social_providers: list[SocialProvider] = []
if os.environ.get("GOOGLE_CLIENT_ID"):
    social_providers.append(
        Google(
            client_id=os.environ["GOOGLE_CLIENT_ID"],
            client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
        )
    )
if os.environ.get("GITHUB_CLIENT_ID"):
    social_providers.append(
        GitHub(
            client_id=os.environ["GITHUB_CLIENT_ID"],
            client_secret=os.environ["GITHUB_CLIENT_SECRET"],
        )
    )

auth = FastAPIAuth(
    Auth(
        # Never write the secret in code. A missing variable stops the application.
        secret=os.environ["AUTHWRIGHT_SECRET"],
        base_url=os.environ.get("BASE_URL", "http://localhost:8000"),
        adapter=SQLAlchemyAdapter(
            async_sessionmaker(engine),
            user=UserTable,
            session=SessionTable,
            account=AccountTable,
            verification=VerificationTable,
            api_key=ApiKeyTable,
        ),
        social_providers=social_providers,
        api_keys=ApiKeys(default_prefix="example_"),
        admin=Admin(),
        change_email=ChangeEmail(),
        delete_user=DeleteUser(),
        email_password=EmailPassword(
            send_reset_password=send_reset_password, revoke_sessions_on_password_reset=True
        ),
        email_verification=EmailVerification(
            send_verification_email=send_verification_email, send_on_sign_up=True
        ),
    )
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    # Good enough for an example. Use Alembic migrations in a real application.
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    yield
    await engine.dispose()


app = FastAPI(title="authwright example", lifespan=lifespan)
app.include_router(auth.router)


@app.get("/me")
async def me(current: Annotated[AuthSession, Depends(auth.require_session)]) -> User:
    """A route that only signed-in users can call."""
    return current.user


@app.get("/api/v1/me")
async def me_by_key(current: Annotated[ApiKeyUser, Depends(auth.require_api_key)]) -> User:
    """A route that programs call with `Authorization: Bearer <key>`."""
    return current.user


@app.get("/admin-only")
async def admin_only(
    current: Annotated[AuthSession, Depends(auth.require_role("admin"))],
) -> User:
    """The first admin is made in server code: `await auth.auth.set_role(user_id, "admin")`."""
    return current.user
