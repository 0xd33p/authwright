"""Tests that every adapter must pass.

Subclass `AdapterContract` in a `test_*.py` file and override the `adapter` fixture.
Besides the core models, the adapter needs a `counter` model with the fields `id`
(string), `count` (integer) and `label` (nullable string).
"""

import asyncio
from datetime import UTC, datetime, timedelta, timezone

import pytest

from authwright import Session, User, Verification
from authwright.adapter import Adapter, Record, SchemaError, SortBy, UniqueViolationError, Where

NOW = datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=UTC)


def user_record(email: str, **fields: object) -> Record:
    return User(name="Ada", email=email).to_record() | fields


def verification_record(identifier: str, **fields: object) -> Record:
    record = Verification(identifier=identifier, value="secret", expires_at=NOW).to_record()
    return record | fields


class AdapterContract:
    @pytest.fixture
    def adapter(self) -> Adapter:
        raise NotImplementedError

    async def test_create_returns_and_stores_the_row(self, adapter: Adapter) -> None:
        record = user_record("ada@example.com", created_at=NOW, updated_at=NOW)

        assert await adapter.create("user", record) == record
        assert await adapter.find_one("user", [Where("id", str(record["id"]))]) == record

    async def test_datetimes_stay_timezone_aware(self, adapter: Adapter) -> None:
        await adapter.create("verification", verification_record("a"))

        found = await adapter.find_one("verification", [Where("identifier", "a")])

        assert found is not None
        expires_at = found["expires_at"]
        assert isinstance(expires_at, datetime)
        assert expires_at.utcoffset() == timedelta(0)

    async def test_changing_a_returned_row_does_not_change_storage(self, adapter: Adapter) -> None:
        created = await adapter.create("user", user_record("ada@example.com"))
        created["name"] = "Changed"

        found = await adapter.find_one("user", [Where("email", "ada@example.com")])

        assert found is not None
        assert found["name"] == "Ada"

    async def test_find_one_returns_none_without_a_match(self, adapter: Adapter) -> None:
        assert await adapter.find_one("user", [Where("email", "nobody@example.com")]) is None

    @pytest.mark.parametrize(
        ("condition", "expected"),
        [
            (Where("email", "b@example.com"), "b"),
            (Where("email", "b@example.com", "ne"), "ac"),
            (Where("email", ["a@example.com", "c@example.com"], "in"), "ac"),
            (Where("email", [], "in"), ""),
            (Where("email", "b@example.com", "lt"), "a"),
            (Where("email", "b@example.com", "lte"), "ab"),
            (Where("email", "b@example.com", "gt"), "c"),
            (Where("email", "b@example.com", "gte"), "bc"),
            (Where("image", None), "bc"),
            (Where("image", None, "ne"), "a"),
            (Where("image", "other.png", "ne"), "a"),
            (Where("email_verified", False), "bc"),
        ],
    )
    async def test_operators(self, adapter: Adapter, condition: Where, expected: str) -> None:
        await adapter.create(
            "user", user_record("a@example.com", image="a.png", email_verified=True)
        )
        await adapter.create("user", user_record("b@example.com"))
        await adapter.create("user", user_record("c@example.com"))

        rows = await adapter.find_many("user", [condition], sort_by=SortBy("email"))

        assert "".join(str(row["email"])[0] for row in rows) == expected
        assert await adapter.count("user", [condition]) == len(expected)

    async def test_datetime_comparison(self, adapter: Adapter) -> None:
        await adapter.create("verification", verification_record("a"))

        async def count(value: datetime) -> int:
            return await adapter.count("verification", [Where("expires_at", value, "lt")])

        assert await count(NOW) == 0
        assert await count(NOW + timedelta(seconds=1)) == 1

    async def test_all_conditions_must_match(self, adapter: Adapter) -> None:
        await adapter.create("user", user_record("a@example.com"))

        where = [Where("email", "a@example.com"), Where("email_verified", True)]

        assert await adapter.find_one("user", where) is None

    async def test_find_many_sorts_and_pages(self, adapter: Adapter) -> None:
        for letter in "bdac":
            await adapter.create("user", user_record(f"{letter}@example.com"))

        async def find(**options: int) -> str:
            rows = await adapter.find_many(
                "user", sort_by=SortBy("email", "desc"), limit=options.get("limit"), offset=1
            )
            return "".join(str(row["email"])[0] for row in rows)

        assert await find() == "cba"
        assert await find(limit=2) == "cb"
        assert await find(limit=0) == ""

    async def test_update_changes_one_row(self, adapter: Adapter) -> None:
        await adapter.create("user", user_record("a@example.com"))
        await adapter.create("user", user_record("b@example.com"))

        updated = await adapter.update("user", [Where("email", "a@example.com")], {"name": "New"})

        assert updated is not None
        assert updated["name"] == "New"
        assert await adapter.count("user", [Where("name", "New")]) == 1

    async def test_update_respects_the_guard(self, adapter: Adapter) -> None:
        await adapter.create("user", user_record("a@example.com"))

        where = [Where("email", "a@example.com"), Where("email_verified", True)]

        assert await adapter.update("user", where, {"name": "New"}) is None
        assert await adapter.count("user", [Where("name", "New")]) == 0

    async def test_update_many_and_delete_many(self, adapter: Adapter) -> None:
        for letter in "abc":
            await adapter.create("user", user_record(f"{letter}@example.com"))
        some = [Where("email", "b@example.com", "gte")]

        assert await adapter.update_many("user", some, {"name": "New"}) == 2
        assert await adapter.delete_many("user", [Where("name", "New")]) == 2
        assert await adapter.count("user") == 1
        assert await adapter.delete_many("user", []) == 1

    async def test_delete_removes_one_row(self, adapter: Adapter) -> None:
        await adapter.create("user", user_record("a@example.com"))
        await adapter.create("user", user_record("b@example.com"))

        await adapter.delete("user", [Where("email", "a@example.com")])
        await adapter.delete("user", [Where("email", "a@example.com")])

        assert [row["email"] for row in await adapter.find_many("user")] == ["b@example.com"]

    async def test_single_row_changes_need_a_condition(self, adapter: Adapter) -> None:
        await adapter.create("user", user_record("a@example.com"))

        with pytest.raises(ValueError, match="condition"):
            await adapter.update("user", [], {"name": "New"})
        with pytest.raises(ValueError, match="condition"):
            await adapter.delete("user", [])
        with pytest.raises(ValueError, match="condition"):
            await adapter.consume_one("user", [])
        with pytest.raises(ValueError, match="condition"):
            await adapter.increment_one("user", [], {})

        assert await adapter.count("user", [Where("name", "Ada")]) == 1

    async def test_single_row_changes_refuse_several_matches(self, adapter: Adapter) -> None:
        await adapter.create("counter", {"id": "a", "count": 1})
        await adapter.create("counter", {"id": "b", "count": 1})
        both = [Where("count", 1)]

        with pytest.raises(ValueError, match="several"):
            await adapter.update("counter", both, {"count": 2})
        with pytest.raises(ValueError, match="several"):
            await adapter.delete("counter", both)
        with pytest.raises(ValueError, match="several"):
            await adapter.increment_one("counter", both, {"count": 1})

        assert await adapter.count("counter", both) == 2

    async def test_missing_values_sort_last(self, adapter: Adapter) -> None:
        for id_, label in (("a", None), ("b", "x"), ("c", "y")):
            await adapter.create("counter", {"id": id_, "count": 0, "label": label})

        ascending = await adapter.find_many("counter", sort_by=SortBy("label"))
        descending = await adapter.find_many("counter", sort_by=SortBy("label", "desc"))

        assert [row["id"] for row in ascending] == ["b", "c", "a"]
        assert [row["id"] for row in descending] == ["c", "b", "a"]

    async def test_datetimes_from_other_time_zones(self, adapter: Adapter) -> None:
        local = NOW.astimezone(timezone(timedelta(hours=7)))
        await adapter.create("verification", verification_record("a", expires_at=local))

        found = await adapter.find_one("verification", [Where("expires_at", local)])

        assert found is not None
        assert found["expires_at"] == NOW

    async def test_unique_fields(self, adapter: Adapter) -> None:
        user = await adapter.create("user", user_record("a@example.com"))
        await adapter.create("user", user_record("b@example.com"))
        session = Session(user_id=str(user["id"]), token="token", expires_at=NOW)
        await adapter.create("session", session.to_record())

        with pytest.raises(UniqueViolationError):
            await adapter.create("user", user_record("a@example.com"))
        with pytest.raises(UniqueViolationError):
            await adapter.create("user", user_record("c@example.com", id=user["id"]))
        with pytest.raises(UniqueViolationError):
            await adapter.create("session", session.to_record() | {"id": "other"})
        with pytest.raises(UniqueViolationError):
            await adapter.update(
                "user", [Where("email", "b@example.com")], {"email": "a@example.com"}
            )

        assert await adapter.count("user") == 2
        assert await adapter.count("session") == 1

    async def test_a_row_can_keep_its_own_unique_value(self, adapter: Adapter) -> None:
        await adapter.create("user", user_record("a@example.com"))

        data = {"email": "a@example.com", "name": "New"}

        assert await adapter.update("user", [Where("email", "a@example.com")], data) is not None

    async def test_simultaneous_creates_keep_one_row(self, adapter: Adapter) -> None:
        results = await asyncio.gather(
            *(adapter.create("user", user_record("a@example.com")) for _ in range(5)),
            return_exceptions=True,
        )

        assert sum(isinstance(result, dict) for result in results) == 1
        assert sum(isinstance(result, UniqueViolationError) for result in results) == 4

    async def test_unknown_models_and_fields(self, adapter: Adapter) -> None:
        with pytest.raises(SchemaError):
            await adapter.find_many("missing")
        with pytest.raises(SchemaError):
            await adapter.find_many("user", [Where("missing", 1)])
        with pytest.raises(SchemaError):
            await adapter.find_many("user", sort_by=SortBy("missing"))
        with pytest.raises(SchemaError):
            await adapter.create("user", user_record("a@example.com", missing=1))

    async def test_consume_one_gives_the_row_to_one_caller(self, adapter: Adapter) -> None:
        await adapter.create("verification", verification_record("a"))

        results = await asyncio.gather(
            *(adapter.consume_one("verification", [Where("identifier", "a")]) for _ in range(5))
        )

        assert sum(result is not None for result in results) == 1
        assert await adapter.count("verification") == 0

    async def test_simultaneous_consumers_get_different_rows(self, adapter: Adapter) -> None:
        for _ in range(3):
            await adapter.create("verification", verification_record("a"))

        results = await asyncio.gather(
            *(adapter.consume_one("verification", [Where("identifier", "a")]) for _ in range(5))
        )

        ids = [row["id"] for row in results if row is not None]
        assert len(ids) == len(set(ids)) == 3

    async def test_consume_one_keeps_other_matches(self, adapter: Adapter) -> None:
        await adapter.create("verification", verification_record("a"))
        await adapter.create("verification", verification_record("a"))

        assert await adapter.consume_one("verification", [Where("identifier", "a")]) is not None
        assert await adapter.count("verification") == 1

    async def test_increment_one_adds_and_sets(self, adapter: Adapter) -> None:
        await adapter.create("counter", {"id": "a", "count": 1})
        await adapter.create("counter", {"id": "b", "count": 1})

        updated = await adapter.increment_one(
            "counter", [Where("id", "a")], {"count": 2}, {"label": "new"}
        )

        expected = {"id": "a", "count": 3, "label": "new"}
        assert updated == expected
        assert await adapter.find_one("counter", [Where("id", "a")]) == expected
        assert await adapter.count("counter", [Where("count", 1)]) == 1
        assert await adapter.increment_one("counter", [Where("id", "c")], {"count": 1}) is None

    async def test_increment_one_never_passes_the_guard(self, adapter: Adapter) -> None:
        await adapter.create("counter", {"id": "a", "count": 0})
        where = [Where("id", "a"), Where("count", 3, "lt")]

        results = await asyncio.gather(
            *(adapter.increment_one("counter", where, {"count": 1}) for _ in range(5))
        )

        assert sorted(int(str(row["count"])) for row in results if row) == [1, 2, 3]
        assert await adapter.count("counter", [Where("count", 3)]) == 1

    async def test_transaction_commits(self, adapter: Adapter) -> None:
        async with adapter.transaction() as transaction:
            await transaction.create("user", user_record("a@example.com"))
            assert await transaction.count("user") == 1

        assert await adapter.count("user") == 1

    async def test_transaction_rolls_back(self, adapter: Adapter) -> None:
        await adapter.create("user", user_record("a@example.com"))

        with pytest.raises(RuntimeError, match="stop"):
            async with adapter.transaction() as transaction:
                await transaction.update("user", [Where("email", "a@example.com")], {"name": "New"})
                await transaction.create("user", user_record("b@example.com"))
                raise RuntimeError("stop")

        rows = await adapter.find_many("user")
        assert [row["name"] for row in rows] == ["Ada"]
