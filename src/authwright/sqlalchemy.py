"""SQLAlchemy models and adapter. Tested with SQLite and PostgreSQL."""

from collections.abc import AsyncGenerator, Generator, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager, contextmanager, nullcontext
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Column,
    ColumnElement,
    DateTime,
    Executable,
    ForeignKey,
    String,
    Text,
    and_,
    delete,
    false,
    func,
    insert,
    select,
    update,
)
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Mapped, class_mapper, mapped_column

from authwright.adapter import (
    Operations,
    Record,
    SchemaError,
    SortBy,
    UniqueViolationError,
    Where,
)
from authwright.models import ADMIN_USER_FIELDS

_POSTGRESQL_UNIQUE_VIOLATION = "23505"
_SQLITE_UNIQUE_VIOLATIONS = {"SQLITE_CONSTRAINT_PRIMARYKEY", "SQLITE_CONSTRAINT_UNIQUE"}


class _CoreMixin:
    id: Mapped[str] = mapped_column(String, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class UserMixin(_CoreMixin):
    __tablename__ = "user"

    name: Mapped[str] = mapped_column(String)
    email: Mapped[str] = mapped_column(String, unique=True)
    email_verified: Mapped[bool] = mapped_column(default=False)
    image: Mapped[str | None] = mapped_column(Text)


class AdminUserMixin(UserMixin):
    """The user model when roles and bans are turned on."""

    role: Mapped[str | None] = mapped_column(String)
    # A default in the database too, so that a migration fills the rows that exist.
    banned: Mapped[bool] = mapped_column(default=False, server_default=false())
    ban_reason: Mapped[str | None] = mapped_column(Text)
    ban_expires: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SessionMixin(_CoreMixin):
    __tablename__ = "session"

    user_id: Mapped[str] = mapped_column(ForeignKey("user.id", ondelete="CASCADE"), index=True)
    token: Mapped[str] = mapped_column(String, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ip_address: Mapped[str | None] = mapped_column(String)
    user_agent: Mapped[str | None] = mapped_column(Text)


class AccountMixin(_CoreMixin):
    __tablename__ = "account"

    user_id: Mapped[str] = mapped_column(ForeignKey("user.id", ondelete="CASCADE"), index=True)
    provider_id: Mapped[str] = mapped_column(String)
    account_id: Mapped[str] = mapped_column(String)
    access_token: Mapped[str | None] = mapped_column(Text)
    refresh_token: Mapped[str | None] = mapped_column(Text)
    id_token: Mapped[str | None] = mapped_column(Text)
    access_token_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    refresh_token_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    scope: Mapped[str | None] = mapped_column(Text)
    password: Mapped[str | None] = mapped_column(Text)


class VerificationMixin(_CoreMixin):
    __tablename__ = "verification"

    identifier: Mapped[str] = mapped_column(String, index=True)
    value: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ApiKeyMixin(_CoreMixin):
    """Needed only when API keys are turned on."""

    __tablename__ = "api_key"

    config_id: Mapped[str] = mapped_column(String, default="default")
    name: Mapped[str | None] = mapped_column(String)
    start: Mapped[str | None] = mapped_column(String)
    reference_id: Mapped[str] = mapped_column(ForeignKey("user.id", ondelete="CASCADE"), index=True)
    prefix: Mapped[str | None] = mapped_column(String)
    key: Mapped[str] = mapped_column(String, unique=True)
    enabled: Mapped[bool] = mapped_column(default=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_request: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    request_count: Mapped[int] = mapped_column(default=0)
    rate_limit_enabled: Mapped[bool] = mapped_column(default=True)
    # Milliseconds, and windows of weeks do not fit in 32 bits.
    rate_limit_time_window: Mapped[int | None] = mapped_column(BigInteger)
    rate_limit_max: Mapped[int | None]


class RateLimitMixin:
    """Needed only when rate limits are stored in the database."""

    __tablename__ = "rate_limit"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    key: Mapped[str] = mapped_column(String, unique=True)
    count: Mapped[int]
    # Milliseconds since 1970, which do not fit in 32 bits.
    last_request: Mapped[int] = mapped_column(BigInteger, index=True)


class _Model:
    """Translates between field names and the columns of a mapped class."""

    def __init__(self, name: str, mapped_class: type[Any]) -> None:
        mapper = class_mapper(mapped_class)
        self.name = name
        # Typed as Any because Table is generic only since SQLAlchemy 2.1.
        self.table: Any = mapper.local_table
        self.columns: dict[str, Column[Any]] = {
            attribute.key: self.table.c[attribute.columns[0].key]
            for attribute in mapper.column_attrs
        }

    def column(self, field: str) -> Column[Any]:
        try:
            return self.columns[field]
        except KeyError:
            raise SchemaError(f"Unknown field on {self.name}: {field}") from None

    @property
    def id(self) -> Column[Any]:
        return self.column("id")

    def fields(self) -> list[ColumnElement[Any]]:
        return [column.label(field) for field, column in self.columns.items()]

    def values(self, data: Mapping[str, object]) -> dict[Column[Any], object]:
        return {self.column(field): _to_database(value) for field, value in data.items()}

    def matches(self, where: Sequence[Where]) -> ColumnElement[bool]:
        # `true()` would be simpler, but not every database has boolean literals.
        return and_(True, *(self._condition(condition) for condition in where))

    def _condition(self, condition: Where) -> ColumnElement[bool]:
        column = self.column(condition.field)
        value = _to_database(condition.value)
        match condition.operator:
            case "eq":
                return column.is_(None) if value is None else column == value
            case "ne":
                return column.is_not(None) if value is None else column != value
            case "lt":
                return column < value
            case "lte":
                return column <= value
            case "gt":
                return column > value
            case "gte":
                return column >= value
            case "in":
                return column.in_(value)  # pyright: ignore[reportArgumentType]


def _to_database(value: object) -> object:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("Datetimes must be timezone-aware")
        # SQLite drops the time zone, so every stored value has to be in UTC.
        return value.astimezone(UTC)
    return value


def _from_database(value: object) -> object:
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return value


def _require_conditions(where: Sequence[Where]) -> None:
    if not where:
        raise ValueError("At least one condition is required to change a single row")


def _is_unique_violation(error: StatementError) -> bool:
    return isinstance(error, IntegrityError) and (
        getattr(error.orig, "sqlstate", None) == _POSTGRESQL_UNIQUE_VIOLATION
        or getattr(error.orig, "sqlite_errorname", None) in _SQLITE_UNIQUE_VIOLATIONS
    )


@contextmanager
def _translate_errors(model: _Model) -> Generator[None]:
    try:
        yield
    except StatementError as error:
        if _is_unique_violation(error):
            # The original message can contain the duplicate value.
            raise UniqueViolationError(f"{model.name} has a duplicate unique value") from None
        # Statement parameters include password hashes and session tokens.
        error.hide_parameters = True
        raise


class _SQLAlchemyOperations:
    """Operations that run in one database session.

    Each change is a single statement, so the database makes it atomic.
    """

    def __init__(self, models: Mapping[str, type[Any]], session: AsyncSession | None) -> None:
        self._mapped_classes = models
        self._models: dict[str, _Model] = {}
        self._current_session = session

    def close(self) -> None:
        self._current_session = None

    def _session(self) -> AbstractAsyncContextManager[AsyncSession]:
        if self._current_session is None:
            raise RuntimeError("This transaction has already ended")
        return nullcontext(self._current_session)

    def _model(self, name: str) -> _Model:
        # Resolved on first use, because SQLAlchemy configures every mapped class at
        # that point and the application may not have imported all of them earlier.
        if name not in self._models:
            if name not in self._mapped_classes:
                raise SchemaError(f"Unknown model: {name}")
            mapped_class = self._mapped_classes[name]
            model = _Model(name, mapped_class)
            if name == "user" and not issubclass(mapped_class, AdminUserMixin):
                # Columns of the application's own with these names are not ours to read.
                for field in ADMIN_USER_FIELDS:
                    model.columns.pop(field, None)
            self._models[name] = model
        return self._models[name]

    async def _fetch(
        self, model: _Model, statement: Executable, *, single: bool = False
    ) -> list[Record]:
        async with self._session() as session:
            with _translate_errors(model):
                rows = (await session.execute(statement)).mappings().all()
            if single and len(rows) > 1:
                # Raising inside the session rolls the change back.
                raise ValueError(f"The conditions match several {model.name} rows")
        return [{field: _from_database(row[field]) for field in model.columns} for row in rows]

    async def _count_changes(self, model: _Model, statement: Executable) -> int:
        async with self._session() as session:
            with _translate_errors(model):
                result: Any = await session.execute(statement)
                return result.rowcount

    async def create(self, model: str, data: Mapping[str, object]) -> Record:
        target = self._model(model)
        statement = insert(target.table).values(target.values(data)).returning(*target.fields())
        return (await self._fetch(target, statement))[0]

    async def find_one(self, model: str, where: Sequence[Where]) -> Record | None:
        return next(iter(await self.find_many(model, where, limit=1)), None)

    async def find_many(
        self,
        model: str,
        where: Sequence[Where] = (),
        *,
        sort_by: SortBy | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[Record]:
        target = self._model(model)
        statement = select(*target.fields()).where(target.matches(where))
        if sort_by is not None:
            column = target.column(sort_by.field)
            order = column.desc() if sort_by.direction == "desc" else column.asc()
            statement = statement.order_by(order.nulls_last())
        if limit is not None:
            statement = statement.limit(limit)
        if offset:
            statement = statement.offset(offset)
        return await self._fetch(target, statement)

    async def count(self, model: str, where: Sequence[Where] = ()) -> int:
        target = self._model(model)
        statement = select(func.count()).select_from(target.table).where(target.matches(where))
        async with self._session() as session:
            with _translate_errors(target):
                return (await session.execute(statement)).scalar_one()

    async def update(
        self, model: str, where: Sequence[Where], data: Mapping[str, object]
    ) -> Record | None:
        _require_conditions(where)
        target = self._model(model)
        return await self._update_one(target, where, target.values(data))

    async def update_many(
        self, model: str, where: Sequence[Where], data: Mapping[str, object]
    ) -> int:
        target = self._model(model)
        statement = update(target.table).where(target.matches(where)).values(target.values(data))
        return await self._count_changes(target, statement)

    async def delete(self, model: str, where: Sequence[Where]) -> None:
        _require_conditions(where)
        target = self._model(model)
        statement = delete(target.table).where(target.matches(where)).returning(target.id)
        async with self._session() as session:
            with _translate_errors(target):
                rows = (await session.execute(statement)).all()
            if len(rows) > 1:
                raise ValueError(f"The conditions match several {model} rows")

    async def delete_many(self, model: str, where: Sequence[Where]) -> int:
        target = self._model(model)
        return await self._count_changes(target, delete(target.table).where(target.matches(where)))

    async def consume_one(self, model: str, where: Sequence[Where]) -> Record | None:
        _require_conditions(where)
        target = self._model(model)
        # Locking the row makes a competing caller wait, then move on to the next match.
        # SQLite has no row locks and runs one write at a time instead.
        candidate = (
            select(target.id).where(target.matches(where)).limit(1).with_for_update()
        ).scalar_subquery()
        statement = delete(target.table).where(target.id == candidate).returning(*target.fields())
        return next(iter(await self._fetch(target, statement)), None)

    async def increment_one(
        self,
        model: str,
        where: Sequence[Where],
        increment: Mapping[str, int],
        data: Mapping[str, object] | None = None,
    ) -> Record | None:
        _require_conditions(where)
        target = self._model(model)
        values = target.values(data or {})
        for field, amount in increment.items():
            column = target.column(field)
            values[column] = column + amount
        return await self._update_one(target, where, values)

    async def _update_one(
        self, target: _Model, where: Sequence[Where], values: dict[Column[Any], object]
    ) -> Record | None:
        statement = (
            update(target.table)
            .where(target.matches(where))
            .values(values)
            .returning(*target.fields())
        )
        return next(iter(await self._fetch(target, statement, single=True)), None)


class SQLAlchemyAdapter(_SQLAlchemyOperations):
    """Implements `authwright.adapter.Adapter`.

    `extra_models` maps additional model names to mapped classes.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        user: type[UserMixin],
        session: type[SessionMixin],
        account: type[AccountMixin],
        verification: type[VerificationMixin],
        rate_limit: type[RateLimitMixin] | None = None,
        api_key: type[ApiKeyMixin] | None = None,
        extra_models: Mapping[str, type[Any]] | None = None,
    ) -> None:
        models: dict[str, type[Any]] = {
            "user": user,
            "session": session,
            "account": account,
            "verification": verification,
            **(extra_models or {}),
        }
        if rate_limit is not None:
            models["rate_limit"] = rate_limit
        if api_key is not None:
            models["api_key"] = api_key
        super().__init__(models, None)
        self._session_factory = session_factory

    def _session(self) -> AbstractAsyncContextManager[AsyncSession]:
        return self._session_factory.begin()

    @asynccontextmanager
    async def transaction(self) -> AsyncGenerator[Operations]:
        async with self._session_factory.begin() as session:
            operations = _SQLAlchemyOperations(self._mapped_classes, session)
            try:
                yield operations
            finally:
                operations.close()
