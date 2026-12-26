from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from test_sqlalchemy import (
    POSTGRESQL_URL,
    AccountModel,
    ApiKeyModel,
    Base,
    RateLimitModel,
    SessionModel,
    UserModel,
    VerificationModel,
)

from authwright.adapter import Adapter
from authwright.memory import MemoryAdapter
from authwright.sqlalchemy import SQLAlchemyAdapter


@pytest.fixture(params=["memory", "sqlite", "postgresql"])
async def adapter(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncGenerator[Adapter]:
    if request.param == "memory":
        yield MemoryAdapter()
        return
    url = f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"
    if request.param == "postgresql":
        if POSTGRESQL_URL is None:
            pytest.skip("AUTHWRIGHT_TEST_POSTGRESQL_URL is not set")
        url = POSTGRESQL_URL
    engine = create_async_engine(url)
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.run_sync(Base.metadata.create_all)
    yield SQLAlchemyAdapter(
        async_sessionmaker(engine),
        user=UserModel,
        session=SessionModel,
        account=AccountModel,
        verification=VerificationModel,
        rate_limit=RateLimitModel,
        api_key=ApiKeyModel,
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
    await engine.dispose()
