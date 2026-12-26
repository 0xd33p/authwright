"""An adapter that keeps data in memory. Use it for tests, not for production."""

import asyncio
import operator
from collections.abc import AsyncGenerator, Callable, Iterable, Mapping, Sequence
from contextlib import asynccontextmanager
from typing import Any

from authwright.adapter import (
    Operations,
    Record,
    SchemaError,
    SortBy,
    UniqueViolationError,
    Where,
)
from authwright.models import Account, ApiKey, Session, User, Verification

_FIELDS: dict[str, frozenset[str]] = {
    "user": frozenset(User.model_fields),
    "session": frozenset(Session.model_fields),
    "account": frozenset(Account.model_fields),
    "verification": frozenset(Verification.model_fields),
    "api_key": frozenset(ApiKey.model_fields),
    "rate_limit": frozenset({"id", "key", "count", "last_request"}),
}
_ADMIN_FIELDS = frozenset({"role", "banned", "ban_reason", "ban_expires"})
_UNIQUE_FIELDS = {
    "user": ("id", "email"),
    "session": ("id", "token"),
    "rate_limit": ("id", "key"),
    "api_key": ("id", "key"),
}
_COMPARE: dict[str, Callable[[Any, Any], bool]] = {
    "eq": operator.eq,
    "ne": operator.ne,
    "lt": operator.lt,
    "lte": operator.le,
    "gt": operator.gt,
    "gte": operator.ge,
    "in": lambda value, options: value in options,
}

_Tables = dict[str, list[Record]]


def _matches(row: Record, where: Sequence[Where]) -> bool:
    for condition in where:
        value = row[condition.field]
        if condition.value is None:
            if (value is None) != (condition.operator == "eq"):
                return False
        elif value is None or not _COMPARE[condition.operator](value, condition.value):
            return False
    return True


class _MemoryOperations:
    """Operations on a set of tables.

    Each method awaits `_ready` first and nothing afterwards, so it is atomic.
    """

    def __init__(self, fields: Mapping[str, frozenset[str]], tables: _Tables) -> None:
        self._fields = fields
        self._tables: _Tables | None = tables

    def close(self) -> None:
        self._tables = None

    async def _ready(self) -> None:
        """Wait until the tables may be used."""

    def _rows(self, model: str, *fields: str) -> list[Record]:
        if self._tables is None:
            raise RuntimeError("This transaction has already ended")
        if model not in self._tables:
            raise SchemaError(f"Unknown model: {model}")
        if unknown := set(fields) - self._fields[model]:
            raise SchemaError(f"Unknown fields on {model}: {', '.join(sorted(unknown))}")
        return self._tables[model]

    def _select(self, model: str, where: Sequence[Where]) -> list[Record]:
        rows = self._rows(model, *(condition.field for condition in where))
        return [row for row in rows if _matches(row, where)]

    def _select_one(self, model: str, where: Sequence[Where]) -> Record | None:
        if not where:
            raise ValueError("At least one condition is required to change a single row")
        rows = self._select(model, where)
        if len(rows) > 1:
            raise ValueError(f"The conditions match several {model} rows")
        return rows[0] if rows else None

    def _write(self, model: str, targets: list[Record], data: Mapping[str, object]) -> None:
        """Apply `data` to rows, checking every unique field before changing anything."""
        rows = self._rows(model, *data)
        for field in _UNIQUE_FIELDS.get(model, ("id",)):
            if field not in data or not targets:
                continue
            others = [row for row in rows if not any(row is target for target in targets)]
            if len(targets) > 1 or any(row[field] == data[field] for row in others):
                raise UniqueViolationError(f"{model}.{field} must be unique")
        for target in targets:
            target.update(data)

    def _remove(self, model: str, target: Record | None) -> None:
        rows = self._rows(model)
        rows[:] = [row for row in rows if row is not target]

    async def create(self, model: str, data: Mapping[str, object]) -> Record:
        await self._ready()
        rows = self._rows(model, *data)
        row: Record = {
            field: None
            for field in self._fields[model]
            # A user has these only if they were given, like the columns of `AdminUserMixin`.
            if model != "user" or field not in _ADMIN_FIELDS
        }
        self._write(model, [row], data)
        rows.append(row)
        return row.copy()

    async def find_one(self, model: str, where: Sequence[Where]) -> Record | None:
        await self._ready()
        row = next(iter(self._select(model, where)), None)
        return row.copy() if row is not None else None

    async def find_many(
        self,
        model: str,
        where: Sequence[Where] = (),
        *,
        sort_by: SortBy | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[Record]:
        await self._ready()
        rows = self._select(model, where)
        if sort_by is not None:
            self._rows(model, sort_by.field)
            field = sort_by.field
            present = [row for row in rows if row[field] is not None]
            missing = [row for row in rows if row[field] is None]

            def sort_key(row: Record) -> Any:
                return row[field]

            present.sort(key=sort_key, reverse=sort_by.direction == "desc")
            rows = present + missing
        end = None if limit is None else offset + limit
        return [row.copy() for row in rows[offset:end]]

    async def count(self, model: str, where: Sequence[Where] = ()) -> int:
        await self._ready()
        return len(self._select(model, where))

    async def update(
        self, model: str, where: Sequence[Where], data: Mapping[str, object]
    ) -> Record | None:
        await self._ready()
        row = self._select_one(model, where)
        self._write(model, [row] if row is not None else [], data)
        return row.copy() if row is not None else None

    async def update_many(
        self, model: str, where: Sequence[Where], data: Mapping[str, object]
    ) -> int:
        await self._ready()
        rows = self._select(model, where)
        self._write(model, rows, data)
        return len(rows)

    async def delete(self, model: str, where: Sequence[Where]) -> None:
        await self._ready()
        self._remove(model, self._select_one(model, where))

    async def delete_many(self, model: str, where: Sequence[Where]) -> int:
        await self._ready()
        selected = self._select(model, where)
        rows = self._rows(model)
        rows[:] = [row for row in rows if not any(row is target for target in selected)]
        return len(selected)

    async def consume_one(self, model: str, where: Sequence[Where]) -> Record | None:
        await self._ready()
        if not where:
            raise ValueError("At least one condition is required to change a single row")
        target = next(iter(self._select(model, where)), None)
        self._remove(model, target)
        return target

    async def increment_one(
        self,
        model: str,
        where: Sequence[Where],
        increment: Mapping[str, int],
        data: Mapping[str, object] | None = None,
    ) -> Record | None:
        await self._ready()
        self._rows(model, *increment)
        row = self._select_one(model, where)
        changes = dict(data or {})
        if row is not None:
            for field, amount in increment.items():
                current = row[field]
                if not isinstance(current, int):
                    raise TypeError(f"{model}.{field} is not a number")
                changes[field] = current + amount
        self._write(model, [row] if row is not None else [], changes)
        return row.copy() if row is not None else None


class MemoryAdapter(_MemoryOperations):
    """Implements `authwright.adapter.Adapter`.

    `extra_fields` maps a model name to more field names. It can extend a core model or
    add a new one, which then needs an `id` field.
    """

    def __init__(self, extra_fields: Mapping[str, Iterable[str]] | None = None) -> None:
        fields = dict(_FIELDS)
        for model, names in (extra_fields or {}).items():
            fields[model] = fields.get(model, frozenset()) | frozenset(names)
        super().__init__(fields, {model: [] for model in fields})
        self._lock = asyncio.Lock()
        self._transaction_task: asyncio.Task[Any] | None = None

    async def _ready(self) -> None:
        if self._transaction_task is asyncio.current_task():
            # Waiting for the lock here would never end.
            raise RuntimeError("Use the object yielded by transaction() inside its block")
        async with self._lock:
            pass

    @asynccontextmanager
    async def transaction(self) -> AsyncGenerator[Operations]:
        await self._ready()
        async with self._lock:
            tables = {model: [row.copy() for row in self._rows(model)] for model in self._fields}
            operations = _MemoryOperations(self._fields, tables)
            self._transaction_task = asyncio.current_task()
            try:
                yield operations
                self._tables = tables
            finally:
                operations.close()
                self._transaction_task = None
