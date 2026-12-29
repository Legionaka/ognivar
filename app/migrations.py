"""Migration inspection, read-only preflight and controlled execution."""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass
from io import StringIO
from pathlib import Path
from typing import Any

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection

from app.config import get_settings, require_direct_migration_url
from app.database import build_engine

EXIT_CURRENT = 0
EXIT_UPGRADE_REQUIRED = 10
EXIT_MULTIPLE_HEADS = 11
EXIT_UNKNOWN_REVISION = 12
EXIT_CONNECTION_ERROR = 13
EXIT_CONFIG_ERROR = 14
EXIT_LOCK_TIMEOUT = 16
EXIT_MIGRATION_FAILED = 17
EXIT_POST_VERIFY_FAILED = 18

MIGRATION_ADVISORY_LOCK_KEY = 779139412

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCRIPT_LOCATION = REPOSITORY_ROOT / "alembic"
DEFAULT_ALEMBIC_INI = REPOSITORY_ROOT / "alembic.ini"


class SchemaInspectionError(RuntimeError):
    """Raised when database schema revision information cannot be inspected safely."""


@dataclass(frozen=True)
class MigrationPreflightResult:
    status: str
    exit_code: int
    current_revisions: tuple[str, ...]
    repository_heads: tuple[str, ...]
    upgrade_required: bool
    schema_compatible: bool
    error_type: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "current_revisions": list(self.current_revisions),
            "repository_heads": list(self.repository_heads),
            "upgrade_required": self.upgrade_required,
            "schema_compatible": self.schema_compatible,
            "exit_code": self.exit_code,
            "error_type": self.error_type,
        }


@dataclass(frozen=True)
class MigrationExecutionResult:
    status: str
    exit_code: int
    applied: bool
    preflight: MigrationPreflightResult
    error_type: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "exit_code": self.exit_code,
            "applied": self.applied,
            "error_type": self.error_type,
            "preflight": self.preflight.to_dict(),
        }


def _alembic_config(
    script_location: Path | None = None,
    alembic_ini: Path | None = None,
    *,
    output_buffer: StringIO | None = None,
) -> Config:
    ini_path = alembic_ini or DEFAULT_ALEMBIC_INI
    location = script_location or DEFAULT_SCRIPT_LOCATION
    if not location.is_dir():
        raise SchemaInspectionError("Alembic script directory is unavailable")
    config = Config(str(ini_path) if ini_path.is_file() else None, output_buffer=output_buffer)
    config.set_main_option("script_location", str(location))
    return config


def repository_heads(
    script_location: Path | None = None,
    alembic_ini: Path | None = None,
) -> tuple[str, ...]:
    script = ScriptDirectory.from_config(_alembic_config(script_location, alembic_ini))
    return tuple(sorted(script.get_heads()))


def _script_directory(script_location: Path | None = None, alembic_ini: Path | None = None):
    return ScriptDirectory.from_config(_alembic_config(script_location, alembic_ini))


def _is_ancestor(script: ScriptDirectory, head: str, candidate: str) -> bool:
    stack = [head]
    seen: set[str] = set()
    while stack:
        revision_id = stack.pop()
        if revision_id == candidate:
            return True
        if revision_id in seen:
            continue
        seen.add(revision_id)
        revision = script.get_revision(revision_id)
        if revision is None:
            return False
        down_revision = revision.down_revision
        if isinstance(down_revision, tuple):
            stack.extend(down_revision)
        elif down_revision:
            stack.append(down_revision)
    return False


def classify_migration_state(
    current_revisions: list[str] | tuple[str, ...],
    heads: list[str] | tuple[str, ...],
    *,
    script_location: Path | None = None,
    alembic_ini: Path | None = None,
    error_type: str | None = None,
    fresh_database: bool = False,
) -> MigrationPreflightResult:
    currents = tuple(sorted(set(current_revisions)))
    head_values = tuple(sorted(set(heads)))
    if len(head_values) != 1:
        return MigrationPreflightResult(
            status="multiple_heads" if head_values else "repository_invalid",
            exit_code=EXIT_MULTIPLE_HEADS if head_values else EXIT_CONFIG_ERROR,
            current_revisions=currents,
            repository_heads=head_values,
            upgrade_required=False,
            schema_compatible=False,
            error_type=error_type,
        )
    head = head_values[0]
    if not currents:
        if fresh_database:
            return MigrationPreflightResult(
                status="fresh_database",
                exit_code=EXIT_UPGRADE_REQUIRED,
                current_revisions=currents,
                repository_heads=head_values,
                upgrade_required=True,
                schema_compatible=False,
                error_type=error_type,
            )
        return MigrationPreflightResult(
            status="unversioned",
            exit_code=EXIT_UNKNOWN_REVISION,
            current_revisions=currents,
            repository_heads=head_values,
            upgrade_required=True,
            schema_compatible=False,
            error_type=error_type,
        )
    if len(currents) != 1:
        return MigrationPreflightResult(
            status="multiple_database_revisions",
            exit_code=EXIT_UNKNOWN_REVISION,
            current_revisions=currents,
            repository_heads=head_values,
            upgrade_required=False,
            schema_compatible=False,
            error_type=error_type,
        )
    current = currents[0]
    script = _script_directory(script_location, alembic_ini)
    try:
        known_revision = script.get_revision(current)
    except Exception:  # noqa: BLE001 - Alembic raises CommandError for unknown revisions
        known_revision = None
    if known_revision is None:
        return MigrationPreflightResult(
            status="unknown_revision",
            exit_code=EXIT_UNKNOWN_REVISION,
            current_revisions=currents,
            repository_heads=head_values,
            upgrade_required=False,
            schema_compatible=False,
            error_type=error_type,
        )
    if current == head:
        return MigrationPreflightResult(
            status="current",
            exit_code=EXIT_CURRENT,
            current_revisions=currents,
            repository_heads=head_values,
            upgrade_required=False,
            schema_compatible=True,
            error_type=error_type,
        )
    if _is_ancestor(script, head, current):
        return MigrationPreflightResult(
            status="upgrade_required",
            exit_code=EXIT_UPGRADE_REQUIRED,
            current_revisions=currents,
            repository_heads=head_values,
            upgrade_required=True,
            schema_compatible=False,
            error_type=error_type,
        )
    return MigrationPreflightResult(
        status="unknown_revision",
        exit_code=EXIT_UNKNOWN_REVISION,
        current_revisions=currents,
        repository_heads=head_values,
        upgrade_required=False,
        schema_compatible=False,
        error_type=error_type,
    )


def _read_revisions_from_connection(connection: Connection) -> tuple[str, ...]:
    inspector = inspect(connection)
    if not inspector.has_table("alembic_version"):
        return ()
    rows = connection.execute(text("SELECT version_num FROM alembic_version")).scalars().all()
    return tuple(sorted(str(row) for row in rows if row))


def _application_tables(connection: Connection) -> tuple[str, ...]:
    inspector = inspect(connection)
    return tuple(
        sorted(
            table
            for table in inspector.get_table_names()
            if table != "alembic_version" and not table.startswith("sqlite_")
        )
    )


def inspect_database_revisions_connection(connection: Connection) -> tuple[str, ...]:
    return _read_revisions_from_connection(connection)


def inspect_schema_from_session(
    session: Any, *, script_location: Path | None = None
) -> tuple[bool, str]:
    """Inspect schema compatibility using an existing session without exposing credentials."""
    try:
        connection = session.connection()
        current_revisions = _read_revisions_from_connection(connection)
        fresh_database = not current_revisions and not _application_tables(connection)
        heads = repository_heads(script_location=script_location)
        result = classify_migration_state(
            current_revisions,
            heads,
            script_location=script_location,
            fresh_database=fresh_database,
        )
    except Exception:  # noqa: BLE001 - never propagate raw database errors to callers
        return False, "inspection_failed"
    if result.schema_compatible:
        return True, "current"
    status_map = {
        "unversioned": "unversioned",
        "multiple_heads": "multiple_heads",
        "multiple_database_revisions": "unknown_revision",
        "unknown_revision": "unknown_revision",
        "repository_invalid": "inspection_failed",
        "upgrade_required": "upgrade_required",
        "fresh_database": "upgrade_required",
    }
    return False, status_map.get(result.status, "incompatible")


def preflight_migrations(
    database_url: str | None = None,
    *,
    script_location: Path | None = None,
    alembic_ini: Path | None = None,
) -> MigrationPreflightResult:
    """Inspect repository heads and the live database revision without changing schema."""
    try:
        direct_url = require_direct_migration_url(
            database_url or get_settings().database_url_unpooled
        )
        heads = repository_heads(script_location, alembic_ini)
    except Exception as exc:  # noqa: BLE001 - sanitized classification only
        return MigrationPreflightResult(
            status="configuration_error",
            exit_code=EXIT_CONFIG_ERROR,
            current_revisions=(),
            repository_heads=(),
            upgrade_required=False,
            schema_compatible=False,
            error_type=type(exc).__name__,
        )
    engine = None
    fresh_database = False
    try:
        engine = build_engine(direct_url)
        with engine.connect() as connection:
            current_revisions = _read_revisions_from_connection(connection)
            fresh_database = not current_revisions and not _application_tables(connection)
    except Exception as exc:  # noqa: BLE001 - avoid surfacing connection URLs
        return MigrationPreflightResult(
            status="connection_failed",
            exit_code=EXIT_CONNECTION_ERROR,
            current_revisions=(),
            repository_heads=heads,
            upgrade_required=False,
            schema_compatible=False,
            error_type=type(exc).__name__,
        )
    finally:
        if engine is not None:
            engine.dispose()
    try:
        return classify_migration_state(
            current_revisions,
            heads,
            script_location=script_location,
            alembic_ini=alembic_ini,
            fresh_database=fresh_database,
        )
    except Exception as exc:  # noqa: BLE001 - sanitized repository failure
        return MigrationPreflightResult(
            status="configuration_error",
            exit_code=EXIT_CONFIG_ERROR,
            current_revisions=current_revisions,
            repository_heads=heads,
            upgrade_required=False,
            schema_compatible=False,
            error_type=type(exc).__name__,
        )


def _acquire_advisory_lock(engine, lock_timeout_seconds: float):
    connection = engine.connect()
    if connection.dialect.name != "postgresql":
        return connection, True
    deadline = time.monotonic() + max(0.0, lock_timeout_seconds)
    while True:
        try:
            acquired = bool(
                connection.execute(
                    text("SELECT pg_try_advisory_lock(:lock_key)"),
                    {"lock_key": MIGRATION_ADVISORY_LOCK_KEY},
                ).scalar_one()
            )
            connection.commit()
        except Exception:
            connection.close()
            raise
        if acquired:
            return connection, True
        if time.monotonic() >= deadline:
            connection.close()
            return None, False
        time.sleep(0.25)


def _release_advisory_lock(connection: Connection | None) -> None:
    if connection is None:
        return
    try:
        if connection.dialect.name == "postgresql":
            connection.execute(
                text("SELECT pg_advisory_unlock(:lock_key)"),
                {"lock_key": MIGRATION_ADVISORY_LOCK_KEY},
            )
            connection.commit()
    except Exception:  # noqa: BLE001 - releasing a session lock on close is best effort
        pass
    finally:
        connection.close()


def apply_migrations(
    database_url: str | None = None,
    *,
    lock_timeout_seconds: float = 30.0,
    script_location: Path | None = None,
    alembic_ini: Path | None = None,
) -> MigrationExecutionResult:
    """Apply pending migrations under an advisory lock after a read-only preflight."""
    if lock_timeout_seconds <= 0:
        raise ValueError("lock_timeout_seconds must be greater than zero")
    initial = preflight_migrations(
        database_url,
        script_location=script_location,
        alembic_ini=alembic_ini,
    )
    if initial.exit_code == EXIT_CURRENT:
        return MigrationExecutionResult(
            status="current",
            exit_code=EXIT_CURRENT,
            applied=False,
            preflight=initial,
        )
    if initial.status not in {"upgrade_required", "fresh_database"}:
        return MigrationExecutionResult(
            status=initial.status,
            exit_code=initial.exit_code,
            applied=False,
            preflight=initial,
            error_type=initial.error_type,
        )
    direct_url = require_direct_migration_url(database_url or get_settings().database_url_unpooled)
    engine = build_engine(direct_url)
    lock_connection: Connection | None = None
    try:
        lock_connection, acquired = _acquire_advisory_lock(engine, lock_timeout_seconds)
        if not acquired:
            return MigrationExecutionResult(
                status="lock_timeout",
                exit_code=EXIT_LOCK_TIMEOUT,
                applied=False,
                preflight=initial,
                error_type="MigrationLockTimeout",
            )
        locked_preflight = preflight_migrations(
            direct_url,
            script_location=script_location,
            alembic_ini=alembic_ini,
        )
        if locked_preflight.exit_code == EXIT_CURRENT:
            return MigrationExecutionResult(
                status="current",
                exit_code=EXIT_CURRENT,
                applied=False,
                preflight=locked_preflight,
            )
        if locked_preflight.status not in {"upgrade_required", "fresh_database"}:
            return MigrationExecutionResult(
                status=locked_preflight.status,
                exit_code=locked_preflight.exit_code,
                applied=False,
                preflight=locked_preflight,
                error_type=locked_preflight.error_type,
            )
        from alembic import command

        config = _alembic_config(script_location, alembic_ini)
        config.attributes["migration_database_url"] = direct_url
        try:
            command.upgrade(config, "head")
        except Exception as exc:  # noqa: BLE001 - sanitized failure classification
            return MigrationExecutionResult(
                status="migration_failed",
                exit_code=EXIT_MIGRATION_FAILED,
                applied=False,
                preflight=locked_preflight,
                error_type=type(exc).__name__,
            )
        verification = preflight_migrations(
            direct_url,
            script_location=script_location,
            alembic_ini=alembic_ini,
        )
        if verification.exit_code != EXIT_CURRENT:
            return MigrationExecutionResult(
                status="post_verify_failed",
                exit_code=EXIT_POST_VERIFY_FAILED,
                applied=True,
                preflight=verification,
                error_type="PostMigrationVerificationFailed",
            )
        return MigrationExecutionResult(
            status="current",
            exit_code=EXIT_CURRENT,
            applied=True,
            preflight=verification,
        )
    finally:
        _release_advisory_lock(lock_connection)
        engine.dispose()


def render_offline_sql(
    database_url: str | None = None,
    *,
    script_location: Path | None = None,
    alembic_ini: Path | None = None,
) -> str:
    """Render the upgrade SQL offline without connecting to a database."""
    direct_url = require_direct_migration_url(database_url or get_settings().database_url_unpooled)
    buffer = StringIO()
    config = _alembic_config(script_location, alembic_ini, output_buffer=buffer)
    config.attributes["migration_database_url"] = direct_url
    from alembic import command

    command.upgrade(config, "head", sql=True)
    return buffer.getvalue()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OGNIVAR database migration control.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    preflight = subparsers.add_parser(
        "preflight", help="read-only inspection of database and repository revisions"
    )
    preflight.add_argument("--json", action="store_true", help="emit sanitized JSON")
    preflight.add_argument("--script-location", type=Path, default=None)
    apply_parser = subparsers.add_parser(
        "apply", help="apply pending migrations under a PostgreSQL advisory lock"
    )
    apply_parser.add_argument("--json", action="store_true", help="emit sanitized JSON")
    apply_parser.add_argument("--lock-timeout-seconds", type=float, default=30.0)
    apply_parser.add_argument("--script-location", type=Path, default=None)
    offline = subparsers.add_parser(
        "offline", help="render migration SQL without connecting to a database"
    )
    offline.add_argument("--output", type=Path, default=None)
    offline.add_argument("--script-location", type=Path, default=None)
    heads = subparsers.add_parser("heads", help="print sorted repository migration heads")
    heads.add_argument("--json", action="store_true")
    heads.add_argument("--script-location", type=Path, default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "preflight":
        result = preflight_migrations(script_location=args.script_location)
        if args.json:
            print(json.dumps(result.to_dict(), sort_keys=True))
        else:
            print(
                "migration preflight: "
                f"status={result.status} current={','.join(result.current_revisions) or 'none'} "
                f"heads={','.join(result.repository_heads) or 'none'}"
            )
        return result.exit_code
    if args.command == "apply":
        try:
            result = apply_migrations(
                lock_timeout_seconds=args.lock_timeout_seconds,
                script_location=args.script_location,
            )
        except Exception as exc:  # noqa: BLE001 - never print connection details
            payload = {"status": "configuration_error", "error_type": type(exc).__name__}
            print(
                json.dumps(payload, sort_keys=True)
                if args.json
                else f"migration apply: status=configuration_error error_type={type(exc).__name__}"
            )
            return EXIT_CONFIG_ERROR
        if args.json:
            print(json.dumps(result.to_dict(), sort_keys=True))
        else:
            print(
                "migration apply: "
                f"status={result.status} applied={str(result.applied).lower()} "
                f"current={','.join(result.preflight.current_revisions) or 'none'} "
                f"heads={','.join(result.preflight.repository_heads) or 'none'}"
            )
        return result.exit_code
    if args.command == "offline":
        try:
            sql = render_offline_sql(script_location=args.script_location)
        except Exception as exc:  # noqa: BLE001 - sanitized failure
            print(
                f"migration offline: status=configuration_error error_type={type(exc).__name__}",
                file=sys.stderr,
            )
            return EXIT_CONFIG_ERROR
        if args.output:
            args.output.write_text(sql, encoding="utf-8")
            print(f"migration offline: status=rendered bytes={len(sql.encode('utf-8'))}")
        else:
            sys.stdout.write(sql)
        return EXIT_CURRENT
    if args.command == "heads":
        try:
            heads = repository_heads(script_location=args.script_location)
        except Exception as exc:  # noqa: BLE001 - sanitized failure
            print(f"error_type={type(exc).__name__}", file=sys.stderr)
            return EXIT_CONFIG_ERROR
        if args.json:
            print(json.dumps({"heads": list(heads)}, sort_keys=True))
        else:
            for head in heads:
                print(head)
        return EXIT_CURRENT
    return EXIT_CONFIG_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
