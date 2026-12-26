"""The interface between authwright and a database."""

from collections.abc import Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol

Scalar = str | int | float | bool | datetime
Record = dict[str, object]
"""One row, keyed by snake_case field name. Datetimes are timezone-aware UTC."""


class AdapterError(Exception):
    """Base class for errors raised by adapters."""


class SchemaError(AdapterError):
    """The model or field does not exist."""


class UniqueViolationError(AdapterError):
    """The write would duplicate a unique value."""


@dataclass(frozen=True, slots=True)
class Where:
    """One condition. Conditions passed together must all match.

    `None` works as in SQL: `Where("image", None)` matches missing values, and a
    missing value never matches any other comparison.
    """

    field: str
    value: Scalar | Sequence[str] | Sequence[int] | None
    operator: Literal["eq", "ne", "lt", "lte", "gt", "gte", "in"] = "eq"

    def __post_init__(self) -> None:
        is_list = isinstance(self.value, Sequence) and not isinstance(self.value, str)
        if is_list != (self.operator == "in"):
            raise ValueError("Use a list of values with the 'in' operator, and only with it")
        if self.value is None and self.operator not in ("eq", "ne"):
            raise ValueError(f"The {self.operator!r} operator cannot compare with None")


@dataclass(frozen=True, slots=True)
class SortBy:
    field: str
    direction: Literal["asc", "desc"] = "asc"


class Operations(Protocol):
    """Operations available both inside and outside a transaction.

    Every method raises `SchemaError` for an unknown model or field. `update`, `delete`
    and `increment_one` raise `ValueError` and change nothing when `where` is empty or
    matches several rows. `consume_one` raises it only when `where` is empty.
    """

    async def create(self, model: str, data: Mapping[str, object]) -> Record:
        """Insert a row. Raise `UniqueViolationError` if it duplicates a unique value."""
        ...

    async def find_one(self, model: str, where: Sequence[Where]) -> Record | None: ...

    async def find_many(
        self,
        model: str,
        where: Sequence[Where] = (),
        *,
        sort_by: SortBy | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[Record]:
        """Return matching rows. Rows without a value for the sort field come last."""
        ...

    async def count(self, model: str, where: Sequence[Where] = ()) -> int: ...

    async def update(
        self, model: str, where: Sequence[Where], data: Mapping[str, object]
    ) -> Record | None:
        """Update one row and return it, or return `None` if nothing matched.

        `where` must include a unique field. Further conditions act as a guard and
        are evaluated atomically with the update.
        """
        ...

    async def update_many(
        self, model: str, where: Sequence[Where], data: Mapping[str, object]
    ) -> int:
        """Update every matching row, or all rows if `where` is empty. Return the count."""
        ...

    async def delete(self, model: str, where: Sequence[Where]) -> None:
        """Delete one row. `where` must include a unique field."""
        ...

    async def delete_many(self, model: str, where: Sequence[Where]) -> int:
        """Delete every matching row, or all rows if `where` is empty. Return the count."""
        ...

    async def consume_one(self, model: str, where: Sequence[Where]) -> Record | None:
        """Atomically delete one row and return it, or return `None` if nothing matched.

        When several callers compete for the same row, exactly one receives it. If
        several rows match, the others must stay.
        """
        ...

    async def increment_one(
        self,
        model: str,
        where: Sequence[Where],
        increment: Mapping[str, int],
        data: Mapping[str, object] | None = None,
    ) -> Record | None:
        """Atomically add to numeric fields of one row, or return `None` if nothing matched.

        `where` must include a unique field. Further conditions act as a guard: with
        `Where("count", 5, "lt")`, competing callers can never push `count` above 5.
        `data` sets other fields in the same step.
        """
        ...


class Adapter(Operations, Protocol):
    def transaction(self) -> AbstractAsyncContextManager[Operations]:
        """Commit everything done through the yielded object, or nothing if it raises.

        Inside the block, use only the yielded object, never the adapter itself. If an
        operation fails, let the block raise: the transaction cannot continue.
        """
        ...
