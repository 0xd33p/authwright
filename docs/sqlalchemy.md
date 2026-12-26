# Using SQLAlchemy

`authwright.sqlalchemy` stores authentication data through SQLAlchemy 2 async sessions. It is tested with SQLite and PostgreSQL.

> [!NOTE]
> This page covers the database layer. The [example application](../examples/fastapi-app/app.py) shows it together with sign-in.

Your project needs `authwright[sqlalchemy]` and an async driver, such as `asyncpg` for PostgreSQL or `aiosqlite` for SQLite.

## Models

Add the mixins to your own declarative base:

```python
from sqlalchemy.orm import DeclarativeBase

from authwright.sqlalchemy import AccountMixin, SessionMixin, UserMixin, VerificationMixin


class Base(DeclarativeBase): ...


class User(UserMixin, Base): ...


class Session(SessionMixin, Base): ...


class Account(AccountMixin, Base): ...


class Verification(VerificationMixin, Base): ...
```

You can add your own columns. They must be nullable or have a default, because authwright does not fill them in.

### Different table or column names

Override what differs. When you rename the user table, override both foreign keys too:

```python
from sqlalchemy import ForeignKey
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from authwright.sqlalchemy import AccountMixin, SessionMixin, UserMixin


class Base(DeclarativeBase): ...


class User(UserMixin, Base):
    __tablename__ = "users"

    email_verified: Mapped[bool] = mapped_column("emailVerified", default=False)


class Session(SessionMixin, Base):
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)


class Account(AccountMixin, Base):
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
```

## Adapter

```python
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from authwright.sqlalchemy import SQLAlchemyAdapter

engine = create_async_engine("postgresql+asyncpg://localhost/app")
adapter = SQLAlchemyAdapter(
    async_sessionmaker(engine),
    user=User,
    session=Session,
    account=Account,
    verification=Verification,
)
```

The adapter opens its own database sessions, separate from the ones in your routes.

## Migrations with Alembic

1. Create the environment with `alembic init -t async migrations`.
2. Set `sqlalchemy.url` in `alembic.ini`.
3. In `migrations/env.py`, import the module that defines your models and set `target_metadata = Base.metadata`.
4. Generate, review and apply the migration:

```bash
alembic revision --autogenerate -m "add authentication tables"
```

```bash
alembic upgrade head
```

## SQLite

SQLite ignores foreign keys unless you enable them for every connection. Without this, deleting a user leaves that user's sessions and accounts behind:

```python
from sqlalchemy import event
from sqlalchemy.ext.asyncio import create_async_engine

engine = create_async_engine("sqlite+aiosqlite:///app.db")


@event.listens_for(engine.sync_engine, "connect")
def enable_foreign_keys(connection, _):
    connection.execute("PRAGMA foreign_keys = ON")
```

Use a database file rather than `:memory:`. An in-memory database shares one connection, so simultaneous requests would also share a transaction.

SQLite returns datetimes without a time zone when you query the models directly. The values are in UTC.
