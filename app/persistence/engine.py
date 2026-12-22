"""SQLite and SQLAlchemy engine, PRAGMA enforcement, UTC types and schema initialization."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, String, TypeDecorator, create_engine, event, select
from sqlalchemy.engine import URL
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

SCHEMA_VERSION = 1
_UTC_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


class PersistenceError(RuntimeError):
    """Sanitized persistence failure; never echo submitted values or raw SQL parameters."""


class UTCDateTime(TypeDecorator[datetime]):
    """Store timezone-aware UTC timestamps as canonical fixed-width ISO-8601 text.

    Fixed-width UTC formatting makes SQLite string ordering match chronological order
    and rejects naive timestamps that could silently mix local and UTC clocks.
    """

    impl = String(32)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Database timestamps must be timezone-aware UTC datetimes")
        return value.astimezone(UTC).strftime(_UTC_FORMAT)

    def process_result_value(self, value: str | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        return datetime.strptime(value, _UTC_FORMAT).replace(tzinfo=UTC)


def validate_database_path(path: Path | str) -> Path:
    """Validate a local SQLite filesystem path and reject URIs or traversal segments."""
    raw = str(path).strip()
    if (
        not raw
        or "\x00" in raw
        or raw == ":memory:"
        or raw.startswith(("sqlite:", "file:"))
        or raw.endswith(("/", "\\"))
    ):
        raise PersistenceError("Invalid SQLite database file path")
    candidate = Path(raw)
    if ".." in candidate.parts or not candidate.name or candidate.name in {".", ".."}:
        raise PersistenceError("Invalid SQLite database file path")
    if candidate.is_symlink():
        raise PersistenceError("SQLite database path must not be a symlink")
    if candidate.exists() and candidate.is_dir():
        raise PersistenceError("SQLite database path must reference a file, not a directory")
    return candidate


def _configure_sqlite_connection(dbapi_connection: Any, *, in_memory: bool) -> None:
    """Enforce foreign keys, lock timeout, secure delete and durable journal settings."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys = ON")
        cursor.execute("PRAGMA busy_timeout = 5000")
        cursor.execute("PRAGMA secure_delete = ON")
        cursor.execute("PRAGMA synchronous = FULL")
        if not in_memory:
            cursor.execute("PRAGMA journal_mode = WAL")
    finally:
        cursor.close()


def create_sqlite_engine(
    database_path: Path | str | None = None, *, in_memory: bool = False
) -> Engine:
    """Create a hardened SQLite SQLAlchemy engine with PRAGMA enforcement on every connection."""
    if in_memory:
        if database_path is not None:
            raise PersistenceError("Cannot combine in_memory=True with a filesystem database path")
        engine = create_engine(
            "sqlite+pysqlite:///:memory:",
            echo=False,
            future=True,
            poolclass=StaticPool,
            connect_args={"check_same_thread": False, "timeout": 5.0},
        )
    else:
        if database_path is None:
            raise PersistenceError("A local SQLite database path is required")
        validated = validate_database_path(database_path)
        try:
            validated.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            raise PersistenceError("Unable to create database parent directory") from None
        url = URL.create("sqlite+pysqlite", database=str(validated))
        engine = create_engine(
            url,
            echo=False,
            future=True,
            connect_args={"timeout": 5.0},
        )

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_connection: Any, _connection_record: Any) -> None:
        _configure_sqlite_connection(dbapi_connection, in_memory=in_memory)

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a session factory that keeps attributes accessible cleanly after commit."""
    return sessionmaker(bind=engine, autoflush=True, expire_on_commit=False)


def _restrict_database_permissions(database_path: Path) -> None:
    """Keep local SQLite database and WAL/SHM sidecars restricted to the owning user."""
    for suffix in ("", "-wal", "-shm"):
        target = Path(f"{database_path}{suffix}")
        if target.is_symlink():
            raise PersistenceError("SQLite database artifact must not be a symlink")
        if target.exists() and target.is_file():
            os.chmod(target, 0o600)


def initialize_database(engine: Engine, *, database_path: Path | str | None = None) -> int:
    """Idempotently create all tables and verify the persisted schema version."""
    from app.persistence.models import Base, SchemaMetadataRow

    validated_path = validate_database_path(database_path) if database_path is not None else None
    try:
        Base.metadata.create_all(bind=engine)
        session_factory = create_session_factory(engine)
        with session_scope(session_factory) as session:
            existing = session.scalar(
                select(SchemaMetadataRow).where(SchemaMetadataRow.key == "schema_version")
            )
            if existing is None:
                session.add(
                    SchemaMetadataRow(
                        key="schema_version",
                        value=str(SCHEMA_VERSION),
                        updated_at=datetime.now(UTC),
                    )
                )
            elif existing.value != str(SCHEMA_VERSION):
                raise PersistenceError("Unsupported persisted database schema version")
        if validated_path is not None:
            _restrict_database_permissions(validated_path)
    except PersistenceError:
        raise
    except (SQLAlchemyError, OSError, ValueError):
        raise PersistenceError("Failed to initialize local SQLite database") from None
    return SCHEMA_VERSION


@contextmanager
def session_scope(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """Run one atomic transaction, rolling back automatically on any exception."""
    session = session_factory()
    try:
        with session.begin():
            yield session
    finally:
        session.close()
