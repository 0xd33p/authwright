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

from authwright import Auth, AuthSession, EmailPassword, User
from authwright.fastapi import FastAPIAuth
from authwright.sqlalchemy import (
    AccountMixin,
    SessionMixin,
    SQLAlchemyAdapter,
    UserMixin,
    VerificationMixin,
)


class Base(DeclarativeBase): ...


class UserTable(UserMixin, Base): ...


class SessionTable(SessionMixin, Base): ...


class AccountTable(AccountMixin, Base): ...


class VerificationTable(VerificationMixin, Base): ...


engine = create_async_engine(
    os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///./authwright-example.db")
)

if engine.dialect.name == "sqlite":

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection: Any, _: Any) -> None:
        connection.execute("PRAGMA foreign_keys = ON")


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
        ),
        email_password=EmailPassword(),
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
