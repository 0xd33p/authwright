import asyncio

import pytest
from adapter_contract import AdapterContract, user_record

from authwright.adapter import Adapter
from authwright.memory import MemoryAdapter


class TestMemoryAdapter(AdapterContract):
    @pytest.fixture
    def adapter(self) -> Adapter:
        return MemoryAdapter({"counter": ["id", "count", "label"]})

    async def test_other_tasks_wait_for_the_transaction(self, adapter: Adapter) -> None:
        async with adapter.transaction() as transaction:
            await transaction.create("user", user_record("a@example.com"))
            count = asyncio.create_task(adapter.count("user"))
            await asyncio.sleep(0)
            assert not count.done()

        assert await count == 1

    async def test_misuse_fails_instead_of_hanging(self, adapter: Adapter) -> None:
        async with adapter.transaction() as transaction:
            with pytest.raises(RuntimeError, match="yielded"):
                await adapter.count("user")

        with pytest.raises(RuntimeError, match="already ended"):
            await transaction.count("user")


async def test_extra_fields_extend_a_core_model() -> None:
    adapter = MemoryAdapter({"user": ["username"]})

    created = await adapter.create("user", user_record("a@example.com", username="ada"))

    assert created["username"] == "ada"
