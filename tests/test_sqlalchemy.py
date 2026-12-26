import os
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest
from adapter_contract import NOW, AdapterContract, user_record
from sqlalchemy import ForeignKey, event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from authwright import Account, Session
from authwright.adapter import Adapter, UniqueViolationError, Where
from authwright.sqlalchemy import (
    AccountMixin,
    ApiKeyMixin,
    RateLimitMixin,
    SessionMixin,
    SQLAlchemyAdapter,
    UserMixin,
    VerificationMixin,
)

POSTGRESQL_URL = os.environ.get("AUTHWRIGHT_TEST_POSTGRESQL_URL")


class Base(DeclarativeBase): ...


class UserModel(UserMixin, Base): ...


class SessionModel(SessionMixin, Base): ...


class AccountModel(AccountMixin, Base): ...


class VerificationModel(VerificationMixin, Base): ...


class RateLimitModel(RateLimitMixin, Base): ...


class ApiKeyModel(ApiKeyMixin, Base): ...


class CounterModel(Base):
    __tablename__ = "counter"

    id: Mapped[str] = mapped_column(primary_key=True)
    count: Mapped[int]
    label: Mapped[str | None]


def build_adapter(engine: AsyncEngine) -> SQLAlchemyAdapter:
    return SQLAlchemyAdapter(
        async_sessionmaker(engine),
        user=UserModel,
        session=SessionModel,
        account=AccountModel,
        verification=VerificationModel,
        rate_limit=RateLimitModel,
        extra_models={"counter": CounterModel},
    )


def sqlite_engine(path: Path) -> AsyncEngine:
    engine = create_async_engine(f"sqlite+aiosqlite:///{path / 'test.db'}")

    @event.listens_for(engine.sync_engine, "connect")
    def enable_foreign_keys(connection: Any, _: object) -> None:  # pyright: ignore[reportUnusedFunction]
        connection.execute("PRAGMA foreign_keys = ON")

    return engine


def session_record(user_id: object, token: str) -> dict[str, object]:
    return Session(user_id=str(user_id), token=token, expires_at=NOW).to_record()


class SQLAlchemyContract(AdapterContract):
    @pytest.fixture
    def engine(self, tmp_path: Path) -> AsyncEngine:
        raise NotImplementedError

    @pytest.fixture
    async def adapter(self, engine: AsyncEngine) -> AsyncGenerator[Adapter]:  # pyright: ignore[reportIncompatibleMethodOverride]
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.drop_all)
            await connection.run_sync(Base.metadata.create_all)
        yield build_adapter(engine)
        await engine.dispose()

    async def test_deleting_a_user_deletes_sessions_and_accounts(self, adapter: Adapter) -> None:
        for email in ("a@example.com", "b@example.com"):
            user = await adapter.create("user", user_record(email))
            account = Account(
                user_id=str(user["id"]), provider_id="credential", account_id=str(user["id"])
            )
            await adapter.create("account", account.to_record())
            await adapter.create("session", session_record(user["id"], email))

        await adapter.delete("user", [Where("email", "a@example.com")])

        assert await adapter.count("account") == 1
        assert await adapter.count("session") == 1

    async def test_failed_account_leaves_no_user(self, adapter: Adapter) -> None:
        user = user_record("a@example.com")

        with pytest.raises(IntegrityError):
            async with adapter.transaction() as transaction:
                await transaction.create("user", user)
                await transaction.create("session", session_record("missing", "token"))

        assert await adapter.count("user") == 0

    async def test_errors_do_not_contain_secrets(self, adapter: Adapter) -> None:
        with pytest.raises(IntegrityError) as missing_user:
            await adapter.create("session", session_record("missing", "hidden-token"))
        user = await adapter.create("user", user_record("a@example.com"))
        await adapter.create("session", session_record(user["id"], "hidden-token"))
        with pytest.raises(UniqueViolationError) as duplicate:
            await adapter.create("session", session_record(user["id"], "hidden-token"))

        assert "hidden-token" not in str(missing_user.value)
        assert "hidden-token" not in str(duplicate.value)
        assert duplicate.value.__suppress_context__

    async def test_ended_transaction_cannot_be_used(self, adapter: Adapter) -> None:
        async with adapter.transaction() as transaction:
            pass

        with pytest.raises(RuntimeError, match="already ended"):
            await transaction.count("user")


class TestSQLite(SQLAlchemyContract):
    @pytest.fixture
    def engine(self, tmp_path: Path) -> AsyncEngine:
        return sqlite_engine(tmp_path)


@pytest.mark.skipif(POSTGRESQL_URL is None, reason="AUTHWRIGHT_TEST_POSTGRESQL_URL is not set")
class TestPostgreSQL(SQLAlchemyContract):
    @pytest.fixture
    def engine(self, tmp_path: Path) -> AsyncEngine:
        assert POSTGRESQL_URL is not None
        return create_async_engine(POSTGRESQL_URL)


async def test_applications_can_rename_tables_and_columns_and_add_their_own(
    tmp_path: Path,
) -> None:
    class CustomBase(DeclarativeBase): ...

    class Member(UserMixin, CustomBase):
        __tablename__ = "members"

        email_verified: Mapped[bool] = mapped_column("emailVerified", default=False)
        plan: Mapped[str] = mapped_column(default="free")

    class MemberSession(SessionMixin, CustomBase):
        user_id: Mapped[str] = mapped_column(ForeignKey("members.id", ondelete="CASCADE"))

    class MemberAccount(AccountMixin, CustomBase):
        user_id: Mapped[str] = mapped_column(ForeignKey("members.id", ondelete="CASCADE"))

    class MemberVerification(VerificationMixin, CustomBase): ...

    engine = sqlite_engine(tmp_path)
    async with engine.begin() as connection:
        await connection.run_sync(CustomBase.metadata.create_all)
    sessions = async_sessionmaker(engine)
    adapter = SQLAlchemyAdapter(
        sessions,
        user=Member,
        session=MemberSession,
        account=MemberAccount,
        verification=MemberVerification,
    )

    await adapter.create("user", user_record("a@example.com"))
    await adapter.update("user", [Where("email_verified", False)], {"email_verified": True})

    async with sessions() as session:
        member = (await session.scalars(select(Member))).one()
    assert member.email_verified
    assert member.plan == "free"
    assert "emailVerified" in Member.__table__.c
    await engine.dispose()
