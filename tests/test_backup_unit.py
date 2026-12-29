import hashlib
import json
import os
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app import backup
from app.backup import (
    BackupError,
    DatabaseInspection,
    ToolInfo,
    ToolResult,
    _atomic_publish,
    _authorize_target_endpoint,
    _endpoint_env,
    _inspect_guarded_target,
    _resolve_pg_tool,
    _run_tool,
    _target_url_from_env,
    create_backup,
    parse_postgres_endpoint,
    restore_backup,
    run_retention,
    verify_backup,
)

SYNTHETIC_PASSWORD = "synthetic_backup_password_123"
SYNTHETIC_URL = (
    "postgresql+psycopg://ognivar:synthetic_backup_password_123@127.0.0.1:5432/ognivar_test"
)


def _write_manifest_pair(
    directory: Path,
    *,
    name: str = "ognivar-backup-20260101T000000Z-abcdef123456.dump",
    content: bytes = b"PGDMP synthetic backup content",
    manifest_overrides: dict | None = None,
    write_manifest: bool = True,
    manifest_bytes: bytes | None = None,
) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    artifact = directory / name
    artifact.write_bytes(content)
    manifest_path = directory / f"{name}.manifest.json"
    manifest = {
        "manifest_format_version": 1,
        "tool_version": "7.7.0",
        "created_at": "2026-01-01T00:00:00Z",
        "postgresql_server_version": "17.6",
        "postgresql_server_major": 17,
        "backup_client_version": "17.6",
        "backup_client_major": 17,
        "archive_format": "pg_dump_custom",
        "artifact_file_name": name,
        "artifact_byte_size": len(content),
        "artifact_sha256": hashlib.sha256(content).hexdigest(),
        "source_database_identity_sha256": hashlib.sha256(b"source").hexdigest(),
        "application_revision": "synthetic-revision",
        "alembic_revision": "0022_mfa_lifecycle_maintenance",
        "verification_status": "verified",
    }
    if manifest_overrides:
        manifest.update(manifest_overrides)
    if write_manifest:
        if manifest_bytes is not None:
            manifest_path.write_bytes(manifest_bytes)
        else:
            manifest_path.write_text(
                json.dumps(manifest, sort_keys=True, separators=(",", ":")),
                encoding="utf-8",
            )
    return artifact, manifest_path


def _fake_tool(monkeypatch, *, version: str = "18.4", major: int = 18):
    monkeypatch.setattr(
        backup,
        "_resolve_pg_tool",
        lambda name, override=None, timeout_seconds=10.0: ToolInfo(
            path=f"/fake/{name}", name=name, version=version, major=major
        ),
    )


def test_parse_endpoint_normalizes_and_rejects_unsafe_configurations():
    endpoint = parse_postgres_endpoint(
        "postgres://user:secret@127.0.0.1:5432/ognivar_test?sslmode=verify-full"
    )
    assert endpoint.host == "127.0.0.1"
    assert endpoint.port == 5432
    assert endpoint.database == "ognivar_test"
    assert endpoint.password == "secret"
    assert "secret" not in repr(endpoint)
    assert endpoint.sslmode == "verify-full"

    neon = parse_postgres_endpoint(
        "postgresql://user:secret@ep-example.us-east-2.aws.neon.tech/neondb?sslmode=disable"
    )
    assert neon.query["sslmode"] == "verify-full"
    assert neon.is_neon is True

    for raw_url, expected_code in (
        ("", "missing_database_configuration"),
        ("sqlite:///tmp/test.db", "unsupported_database_url"),
        (
            "postgresql+psycopg://user:secret@127.0.0.1/ognivar_test?sslmode=disable",
            "insecure_tls_disabled",
        ),
        (
            "postgresql+psycopg://user:secret@127.0.0.1/ognivar_test?unknown_option=1",
            "unsupported_database_url_parameter",
        ),
        ("not-a-url", "invalid_database_configuration"),
    ):
        with pytest.raises(BackupError) as exc_info:
            parse_postgres_endpoint(raw_url)
        assert exc_info.value.code == expected_code
        assert "secret" not in str(exc_info.value)
        assert "secret" not in json.dumps(exc_info.value.to_dict())


def test_tool_environment_is_allowlisted_and_does_not_inherit_application_secrets(monkeypatch):
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", "M" * 40)
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "bootstrap-secret")
    monkeypatch.setenv("DATABASE_URL", "postgresql://should-not-inherit")
    endpoint = parse_postgres_endpoint(SYNTHETIC_URL)
    env = _endpoint_env(endpoint, application_name="ognivar-backup")
    assert env["PGHOST"] == "127.0.0.1"
    assert env["PGPORT"] == "5432"
    assert env["PGUSER"] == "ognivar"
    assert env["PGDATABASE"] == "ognivar_test"
    assert env["PGPASSWORD"] == SYNTHETIC_PASSWORD
    assert "OGNIVAR_MFA_ENCRYPTION_KEY" not in env
    assert "OGNIVAR_BOOTSTRAP_KEY" not in env
    assert "DATABASE_URL" not in env


def test_run_tool_timeout_is_bounded_and_kills_child():
    started = time.monotonic()
    result = _run_tool(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        env=backup._minimal_environment(),
        timeout_seconds=0.3,
        tool_name="synthetic",
    )
    elapsed = time.monotonic() - started
    assert result.timed_out is True
    assert elapsed < 5
    assert result.stdout_preview == b""


def test_verify_valid_manifest_and_all_failure_cases(tmp_path, monkeypatch):
    _fake_tool(monkeypatch)
    monkeypatch.setattr(backup, "_pg_restore_list", lambda *args, **kwargs: (True, None))
    artifact, manifest_path = _write_manifest_pair(tmp_path)
    report = verify_backup(artifact)
    assert report["valid"] is True
    assert report["checks"]["sha256_matches"] is True
    assert report["metadata"]["alembic_revision"] == "0022_mfa_lifecycle_maintenance"

    missing = verify_backup(tmp_path / "missing.dump")
    assert missing["valid"] is False
    assert any(error["code"] == "artifact_missing" for error in missing["errors"])

    artifact_no_manifest, _ = _write_manifest_pair(
        tmp_path / "nom",
        name="ognivar-backup-20260101T000001Z-abcdef123456.dump",
        write_manifest=False,
    )
    missing_manifest = verify_backup(artifact_no_manifest)
    assert missing_manifest["valid"] is False
    assert any(error["code"] == "manifest_missing" for error in missing_manifest["errors"])

    corrupt_manifest_dir = tmp_path / "corrupt"
    corrupt_artifact, corrupt_manifest = _write_manifest_pair(
        corrupt_manifest_dir,
        name="ognivar-backup-20260101T000002Z-abcdef123456.dump",
        manifest_bytes=b"{not-json",
    )
    corrupt_report = verify_backup(corrupt_artifact)
    assert corrupt_report["valid"] is False
    assert any(error["code"] == "invalid_manifest_json" for error in corrupt_report["errors"])

    wrong_checksum_artifact, _ = _write_manifest_pair(
        tmp_path / "checksum",
        name="ognivar-backup-20260101T000003Z-abcdef123456.dump",
        manifest_overrides={"artifact_sha256": "0" * 64},
    )
    wrong_checksum = verify_backup(wrong_checksum_artifact)
    assert wrong_checksum["valid"] is False
    assert wrong_checksum["checks"]["sha256_matches"] is False
    assert any(error["code"] == "checksum_mismatch" for error in wrong_checksum["errors"])

    wrong_size_artifact, _ = _write_manifest_pair(
        tmp_path / "size",
        name="ognivar-backup-20260101T000004Z-abcdef123456.dump",
        manifest_overrides={"artifact_byte_size": 99999},
    )
    wrong_size = verify_backup(wrong_size_artifact)
    assert wrong_size["checks"]["artifact_size_matches"] is False
    assert wrong_size["valid"] is False

    unsupported_artifact, _ = _write_manifest_pair(
        tmp_path / "version",
        name="ognivar-backup-20260101T000005Z-abcdef123456.dump",
        manifest_overrides={"manifest_format_version": 99},
    )
    unsupported = verify_backup(unsupported_artifact)
    assert unsupported["valid"] is False
    assert any(error["code"] == "unsupported_manifest_version" for error in unsupported["errors"])

    tampered_artifact, _ = _write_manifest_pair(
        tmp_path / "tampered",
        name="ognivar-backup-20260101T000006Z-abcdef123456.dump",
    )
    tampered_artifact.write_bytes(tampered_artifact.read_bytes()[:-2])
    tampered = verify_backup(tampered_artifact)
    assert tampered["valid"] is False
    assert tampered["checks"]["artifact_size_matches"] is False
    assert tampered["checks"]["sha256_matches"] is False


def test_verify_reports_archive_and_tool_failures_without_raw_output(tmp_path, monkeypatch):
    artifact, _ = _write_manifest_pair(tmp_path)

    def failing_list(_path, _tool, *, timeout_seconds):
        return False, "archive_unreadable"

    _fake_tool(monkeypatch, version="18.4", major=18)
    monkeypatch.setattr(backup, "_pg_restore_list", failing_list)
    report = verify_backup(artifact)
    assert report["valid"] is False
    assert report["checks"]["archive_readable"] is False
    assert any(error["code"] == "archive_unreadable" for error in report["errors"])

    _fake_tool(monkeypatch, version="16.4", major=16)
    monkeypatch.setattr(backup, "_pg_restore_list", lambda *args, **kwargs: (True, None))
    incompatible = verify_backup(artifact)
    assert incompatible["valid"] is False
    assert incompatible["checks"]["tooling_compatible"] is False
    assert any(error["code"] == "incompatible_tooling" for error in incompatible["errors"])

    def missing_tool(*args, **kwargs):
        raise BackupError("pg_tool_missing", "PostgreSQL tool pg_restore was not found on PATH")

    monkeypatch.setattr(backup, "_resolve_pg_tool", missing_tool)
    missing = verify_backup(artifact)
    assert missing["valid"] is False
    assert any(error["code"] == "pg_tool_missing" for error in missing["errors"])


def _inspection() -> DatabaseInspection:
    return DatabaseInspection(
        server_version="17.6",
        server_major=17,
        identity_sha256=hashlib.sha256(b"source-db").hexdigest(),
        is_empty=True,
        alembic_revision="0022_mfa_lifecycle_maintenance",
        live_host="127.0.0.1",
        live_port=5432,
        live_database="ognivar_source_test",
    )


def _patch_create_success(monkeypatch, output_dir: Path, *, argv_log: list[str] | None = None):
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", SYNTHETIC_URL)
    monkeypatch.setattr(backup, "inspect_database", lambda *args, **kwargs: _inspection())
    _fake_tool(monkeypatch, version="18.4", major=18)

    def fake_run_tool(args, *, env, timeout_seconds, tool_name, capture_stdout=False):
        if argv_log is not None:
            argv_log.extend(args)
        if args[0] == "/fake/pg_dump":
            file_arg = next(item for item in args if item.startswith("--file="))
            Path(file_arg.split("=", 1)[1]).write_bytes(b"PGDMP synthetic archive")
        return ToolResult(returncode=0, timed_out=False, stdout_size=16, stderr_size=0)

    monkeypatch.setattr(backup, "_run_tool", fake_run_tool)


def test_create_backup_success_atomic_finalization_and_permissions(tmp_path, monkeypatch):
    argv_log: list[str] = []
    _patch_create_success(monkeypatch, tmp_path, argv_log=argv_log)
    result = create_backup(output_dir=tmp_path)
    assert result["status"] == "created"
    artifact = tmp_path / result["artifact_name"]
    manifest = tmp_path / result["manifest_name"]
    assert artifact.is_file()
    assert manifest.is_file()
    assert not any(path.name.endswith(".partial") for path in tmp_path.iterdir())
    manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
    assert manifest_data["manifest_format_version"] == 1
    assert manifest_data["artifact_file_name"] == artifact.name
    assert manifest_data["verification_status"] == "verified"
    assert manifest_data["alembic_revision"] == "0022_mfa_lifecycle_maintenance"
    assert "PGPASSWORD" not in " ".join(argv_log)
    assert "synthetic_backup_password_123" not in " ".join(argv_log)
    assert "DATABASE_URL" not in manifest.read_text(encoding="utf-8")
    assert "synthetic_backup_password_123" not in manifest.read_text(encoding="utf-8")
    if os.name != "nt":
        assert artifact.stat().st_mode & 0o777 == 0o600
        assert manifest.stat().st_mode & 0o777 == 0o600


def test_atomic_publish_refuses_to_overwrite_existing_artifact(tmp_path):
    temp = tmp_path / "temp.partial"
    temp.write_bytes(b"new")
    final = tmp_path / "final.dump"
    final.write_bytes(b"existing")
    with pytest.raises(BackupError) as exc_info:
        _atomic_publish(temp, final)
    assert exc_info.value.code == "artifact_exists"
    assert final.read_bytes() == b"existing"


def test_create_backup_collision_does_not_overwrite_existing_artifact(tmp_path, monkeypatch):
    _patch_create_success(monkeypatch, tmp_path)
    fixed_time = datetime(2026, 1, 1, tzinfo=UTC)

    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return fixed_time

    monkeypatch.setattr(backup, "datetime", FixedDateTime)
    monkeypatch.setattr(backup.secrets, "token_hex", lambda _n: "abcdef123456")
    existing = tmp_path / "ognivar-backup-20260101T000000Z-abcdef123456.dump"
    existing.write_bytes(b"existing artifact")
    error = None
    try:
        create_backup(output_dir=tmp_path)
    except BackupError as exc:
        error = exc
    assert error is not None
    assert error.code == "artifact_exists"
    assert existing.read_bytes() == b"existing artifact"


def test_create_backup_cleans_published_artifact_if_manifest_publication_fails(
    tmp_path, monkeypatch
):
    real_publish = backup._atomic_publish
    for label, failure in (
        ("error", BackupError("artifact_exists", "simulated manifest collision")),
        ("interrupt", KeyboardInterrupt()),
    ):
        directory = tmp_path / label
        directory.mkdir()
        _patch_create_success(monkeypatch, directory)

        def fail_on_manifest(temp_path, final_path, *, failure=failure):
            if final_path.name.endswith(".manifest.json"):
                raise failure
            return real_publish(temp_path, final_path)

        monkeypatch.setattr(backup, "_atomic_publish", fail_on_manifest)
        with pytest.raises(type(failure)):
            create_backup(output_dir=directory)
        assert list(directory.iterdir()) == []
        monkeypatch.setattr(backup, "_atomic_publish", real_publish)


def test_create_backup_failure_timeout_and_interrupt_cleanup(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", SYNTHETIC_URL)
    monkeypatch.setattr(backup, "inspect_database", lambda *args, **kwargs: _inspection())
    _fake_tool(monkeypatch)

    def failing_tool(args, *, env, timeout_seconds, tool_name, capture_stdout=False):
        if args[0] == "/fake/pg_dump":
            file_arg = next(item for item in args if item.startswith("--file="))
            Path(file_arg.split("=", 1)[1]).write_bytes(b"partial bytes")
            return ToolResult(returncode=1, timed_out=False, stdout_size=0, stderr_size=10)
        return ToolResult(returncode=0, timed_out=False, stdout_size=10, stderr_size=0)

    monkeypatch.setattr(backup, "_run_tool", failing_tool)
    with pytest.raises(BackupError) as exc_info:
        create_backup(output_dir=tmp_path)
    assert exc_info.value.code == "pg_dump_failed"
    assert list(tmp_path.iterdir()) == []

    def timeout_tool(args, *, env, timeout_seconds, tool_name, capture_stdout=False):
        if args[0] == "/fake/pg_dump":
            file_arg = next(item for item in args if item.startswith("--file="))
            Path(file_arg.split("=", 1)[1]).write_bytes(b"partial bytes")
            return ToolResult(returncode=None, timed_out=True, stdout_size=0, stderr_size=0)
        return ToolResult(returncode=0, timed_out=False, stdout_size=10, stderr_size=0)

    monkeypatch.setattr(backup, "_run_tool", timeout_tool)
    with pytest.raises(BackupError) as exc_info:
        create_backup(output_dir=tmp_path)
    assert exc_info.value.code == "pg_dump_timeout"
    assert list(tmp_path.iterdir()) == []

    def interrupted_tool(args, *, env, timeout_seconds, tool_name, capture_stdout=False):
        file_arg = next(item for item in args if item.startswith("--file="))
        Path(file_arg.split("=", 1)[1]).write_bytes(b"partial bytes")
        raise KeyboardInterrupt

    monkeypatch.setattr(backup, "_run_tool", interrupted_tool)
    with pytest.raises(KeyboardInterrupt):
        create_backup(output_dir=tmp_path)
    assert list(tmp_path.iterdir()) == []

    def unreadable_archive(args, *, env, timeout_seconds, tool_name, capture_stdout=False):
        if args[0] == "/fake/pg_dump":
            file_arg = next(item for item in args if item.startswith("--file="))
            Path(file_arg.split("=", 1)[1]).write_bytes(b"not a valid archive")
            return ToolResult(returncode=0, timed_out=False, stdout_size=0, stderr_size=0)
        return ToolResult(returncode=1, timed_out=False, stdout_size=0, stderr_size=0)

    monkeypatch.setattr(backup, "_run_tool", unreadable_archive)
    with pytest.raises(BackupError) as exc_info:
        create_backup(output_dir=tmp_path)
    assert exc_info.value.code == "generated_artifact_verification_failed"
    assert list(tmp_path.iterdir()) == []


def test_create_backup_rejects_incompatible_tools(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", SYNTHETIC_URL)
    monkeypatch.setattr(backup, "inspect_database", lambda *args, **kwargs: _inspection())
    monkeypatch.setattr(
        backup,
        "_resolve_pg_tool",
        lambda name, override=None, timeout_seconds=10.0: ToolInfo(
            path=f"/fake/{name}", name=name, version="16.4", major=16
        ),
    )
    with pytest.raises(BackupError) as exc_info:
        create_backup(output_dir=tmp_path)
    assert exc_info.value.code == "incompatible_pg_dump_version"
    assert list(tmp_path.iterdir()) == []

    def resolve(name, override=None, timeout_seconds=10.0):
        if name == "pg_dump":
            return ToolInfo(path="/fake/pg_dump", name=name, version="18.4", major=18)
        return ToolInfo(path="/fake/pg_restore", name=name, version="17.6", major=17)

    monkeypatch.setattr(backup, "_resolve_pg_tool", resolve)
    with pytest.raises(BackupError) as exc_info:
        create_backup(output_dir=tmp_path)
    assert exc_info.value.code == "incompatible_pg_restore_version"
    assert list(tmp_path.iterdir()) == []


def test_cli_errors_are_sanitized_and_do_not_echo_credentials(monkeypatch, capsys):
    monkeypatch.delenv("DATABASE_URL_UNPOOLED", raising=False)
    code = backup.main(
        ["create", "--source-env", "DATABASE_URL_UNPOOLED", "--output-dir", "unused"]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "missing_source_configuration" in captured.err

    monkeypatch.setenv(
        "DATABASE_URL_UNPOOLED",
        "postgresql+psycopg://ognivar:synthetic_secret_pw@127.0.0.1:5432/ognivar_test?sslmode=disable",
    )
    code = backup.main(["create", "--output-dir", "unused"])
    captured = capsys.readouterr()
    assert code == 1
    assert "insecure_tls_disabled" in captured.err
    assert "synthetic_secret_pw" not in captured.out + captured.err


def test_cli_keeps_json_stdout_clean_when_commands_log(monkeypatch, capsys):
    def command_that_logs(_args):
        print('{"level":"info","message":"synthetic startup log"}')
        return 0, {"status": "ok", "valid": True}

    monkeypatch.setattr(backup, "_run_command", command_that_logs)
    code = backup.main(["verify", "--artifact", "synthetic.dump"])
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out) == {"status": "ok", "valid": True}
    assert "synthetic startup log" in captured.err

    def command_interrupted(_args):
        raise KeyboardInterrupt

    monkeypatch.setattr(backup, "_run_command", command_interrupted)
    code = backup.main(["verify", "--artifact", "synthetic.dump"])
    captured = capsys.readouterr()
    assert code == backup.EXIT_INTERRUPTED
    assert json.loads(captured.err)["error"]["code"] == "interrupted"
    assert captured.out == ""


def test_cli_restore_requires_explicit_isolation_acknowledgement(monkeypatch, capsys):
    monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", SYNTHETIC_URL)
    code = backup.main(
        [
            "restore",
            "--artifact",
            "missing.dump",
            "--target-env",
            "OGNIVAR_RESTORE_DATABASE_URL",
        ]
    )
    captured = capsys.readouterr()
    assert code == backup.EXIT_UNSAFE_TARGET
    assert captured.out == ""
    assert json.loads(captured.err)["error"]["code"] == "restore_mode_required"


def test_nonlocal_endpoints_require_explicit_tls_and_neon_identity_normalizes():
    backup._ensure_transport_security(parse_postgres_endpoint(SYNTHETIC_URL))
    nonlocal_base = "postgresql+psycopg://ognivar:synthetic@db.example.invalid:5432/ognivar_test"
    for raw_url in (
        nonlocal_base,
        f"{nonlocal_base}?sslmode=prefer",
        f"{nonlocal_base}?sslmode=allow",
    ):
        with pytest.raises(BackupError) as exc_info:
            backup._ensure_transport_security(parse_postgres_endpoint(raw_url))
        assert exc_info.value.code == "insecure_tls_configuration"
    for mode in ("require", "verify-ca", "verify-full"):
        backup._ensure_transport_security(
            parse_postgres_endpoint(f"{nonlocal_base}?sslmode={mode}")
        )
    pooler = parse_postgres_endpoint(
        "postgresql://user:secret@ep-example-pooler.us-east-2.aws.neon.tech/neondb"
    )
    direct = parse_postgres_endpoint(
        "postgresql://user:secret@ep-example.us-east-2.aws.neon.tech/neondb?sslmode=verify-full"
    )
    assert backup._endpoint_identity_key(pooler) == backup._endpoint_identity_key(direct)


def test_target_safety_guard_rejects_unsafe_targets(monkeypatch):
    local_url = SYNTHETIC_URL

    def authorize(raw_url, **overrides):
        options = {
            "mode": "isolated-rehearsal",
            "confirm_isolated_target": True,
            "allow_nonlocal_isolated": False,
            "allow_neon_isolated_branch": False,
        }
        options.update(overrides)
        return _authorize_target_endpoint(
            target_env="OGNIVAR_RESTORE_DATABASE_URL",
            raw_url=raw_url,
            **options,
        )

    with pytest.raises(BackupError) as exc_info:
        authorize(local_url, mode=None)
    assert exc_info.value.code == "restore_mode_required"
    with pytest.raises(BackupError) as exc_info:
        authorize(local_url, confirm_isolated_target=False)
    assert exc_info.value.code == "isolated_target_confirmation_required"
    with pytest.raises(BackupError) as exc_info:
        authorize(local_url, mode="production")
    assert exc_info.value.code == "restore_mode_required"

    with pytest.raises(BackupError) as exc_info:
        _target_url_from_env("DATABASE_URL")
    assert exc_info.value.code == "production_configuration_alias_rejected"

    with pytest.raises(BackupError) as exc_info:
        _target_url_from_env("PROD_DATABASE_URL")
    assert exc_info.value.code == "production_configuration_alias_rejected"

    with pytest.raises(BackupError) as exc_info:
        _target_url_from_env("OGNIVAR_RESTORE_DATABASE_URL")
    assert exc_info.value.code == "missing_target_configuration"

    with pytest.raises(BackupError) as exc_info:
        authorize(
            "postgresql+psycopg://ognivar:synthetic@db.example.invalid:5432/ognivar_restore_test"
        )
    assert exc_info.value.code == "nonlocal_target_acknowledgement_required"

    with pytest.raises(BackupError) as exc_info:
        authorize(
            "postgresql+psycopg://ognivar:synthetic@db.example.invalid:5432/ognivar_restore_test",
            allow_nonlocal_isolated=True,
        )
    assert exc_info.value.code == "insecure_tls_configuration"
    assert exc_info.value.exit_code == backup.EXIT_UNSAFE_TARGET

    neon_direct = (
        "postgresql+psycopg://user:synthetic@ep-example.us-east-2.aws.neon.tech"
        "/neondb?sslmode=verify-full"
    )
    with pytest.raises(BackupError) as exc_info:
        authorize(neon_direct, allow_nonlocal_isolated=True)
    assert exc_info.value.code == "neon_production_target_rejected"

    neon_pooler = (
        "postgresql+psycopg://user:synthetic@ep-example-pooler.us-east-2.aws.neon.tech"
        "/neondb?sslmode=verify-full"
    )
    with pytest.raises(BackupError) as exc_info:
        authorize(
            neon_pooler,
            allow_nonlocal_isolated=True,
            allow_neon_isolated_branch=True,
        )
    assert exc_info.value.code == "neon_pooler_target_rejected"

    with pytest.raises(BackupError) as exc_info:
        authorize("postgresql+psycopg://ognivar:synthetic@127.0.0.1:5432/production")
    assert exc_info.value.code == "production_database_name_rejected"

    with pytest.raises(BackupError) as exc_info:
        authorize(
            "postgresql+psycopg://ognivar:synthetic@127.0.0.1:5432/ognivar_restore_test"
            "?sslmode=disable"
        )
    assert exc_info.value.code == "insecure_tls_disabled"

    monkeypatch.setattr(
        backup,
        "_configured_application_endpoint_keys",
        lambda: {("127.0.0.1", 5432, "ognivar_test")},
    )
    with pytest.raises(BackupError) as exc_info:
        authorize(local_url)
    assert exc_info.value.code == "configured_application_database_rejected"


def test_guarded_target_collision_empty_and_identity_failure(monkeypatch):
    endpoint = parse_postgres_endpoint(SYNTHETIC_URL)
    source_hash = hashlib.sha256(b"source-db").hexdigest()
    inspection = DatabaseInspection(
        server_version="17.6",
        server_major=17,
        identity_sha256=source_hash,
        is_empty=True,
        alembic_revision=None,
        live_host="127.0.0.1",
        live_port=5432,
        live_database="ognivar_test",
    )
    monkeypatch.setattr(backup, "inspect_database", lambda *args, **kwargs: inspection)
    with pytest.raises(BackupError) as exc_info:
        _inspect_guarded_target(
            endpoint, manifest_source_identity_sha256=source_hash, require_empty=True
        )
    assert exc_info.value.code == "source_target_identity_collision"

    nonempty = DatabaseInspection(
        server_version="17.6",
        server_major=17,
        identity_sha256=hashlib.sha256(b"other-db").hexdigest(),
        is_empty=False,
        alembic_revision=None,
        live_host="127.0.0.1",
        live_port=5432,
        live_database="ognivar_test",
    )
    monkeypatch.setattr(backup, "inspect_database", lambda *args, **kwargs: nonempty)
    with pytest.raises(BackupError) as exc_info:
        _inspect_guarded_target(
            endpoint, manifest_source_identity_sha256=source_hash, require_empty=True
        )
    assert exc_info.value.code == "target_database_not_empty"

    def unavailable(*args, **kwargs):
        raise BackupError("database_connection_failed", "Could not connect")

    monkeypatch.setattr(backup, "inspect_database", unavailable)
    with pytest.raises(BackupError) as exc_info:
        _inspect_guarded_target(
            endpoint, manifest_source_identity_sha256=source_hash, require_empty=True
        )
    assert exc_info.value.code == "target_identity_unavailable"
    assert exc_info.value.exit_code == backup.EXIT_UNSAFE_TARGET


def test_restore_refuses_invalid_artifact_before_target_mutation(monkeypatch):
    monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", SYNTHETIC_URL)
    monkeypatch.setattr(
        backup,
        "verify_backup",
        lambda *args, **kwargs: {"valid": False, "errors": [{"code": "checksum_mismatch"}]},
    )
    called = {"run": False}
    monkeypatch.setattr(backup, "_run_tool", lambda *args, **kwargs: called.update(run=True))
    with pytest.raises(BackupError) as exc_info:
        restore_backup(
            artifact_path="missing.dump",
            target_env="OGNIVAR_RESTORE_DATABASE_URL",
            mode="isolated-rehearsal",
            confirm_isolated_target=True,
        )
    assert exc_info.value.code == "artifact_verification_failed"
    assert exc_info.value.exit_code == backup.EXIT_VERIFY_FAILED
    assert called["run"] is False


def _write_retention_file(
    directory: Path,
    *,
    name: str,
    age_hours: float,
    content: bytes = b"PGDMP synthetic archive",
    valid_manifest: bool = True,
) -> Path:
    artifact = directory / name
    artifact.write_bytes(content)
    created_at = datetime.now(UTC) - timedelta(hours=age_hours)
    manifest = {
        "manifest_format_version": 1,
        "tool_version": "7.7.0",
        "created_at": created_at.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "postgresql_server_version": "17.6",
        "postgresql_server_major": 17,
        "backup_client_version": "17.6",
        "backup_client_major": 17,
        "archive_format": "pg_dump_custom",
        "artifact_file_name": name,
        "artifact_byte_size": len(content),
        "artifact_sha256": hashlib.sha256(content).hexdigest(),
        "source_database_identity_sha256": hashlib.sha256(b"source").hexdigest(),
        "application_revision": "synthetic",
        "alembic_revision": "0022_mfa_lifecycle_maintenance",
        "verification_status": "verified",
    }
    if not valid_manifest:
        manifest["artifact_sha256"] = "0" * 64
    (directory / f"{name}.manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")), encoding="utf-8"
    )
    return artifact


def test_retention_dry_run_apply_preserves_newest_recent_unrelated_and_invalid(tmp_path):
    old1 = _write_retention_file(
        tmp_path, name="ognivar-backup-20250101T000000Z-aaaaaaaaaaaa.dump", age_hours=1000
    )
    old2 = _write_retention_file(
        tmp_path, name="ognivar-backup-20250102T000000Z-bbbbbbbbbbbb.dump", age_hours=900
    )
    old3 = _write_retention_file(
        tmp_path, name="ognivar-backup-20250103T000000Z-cccccccccccc.dump", age_hours=800
    )
    recent = _write_retention_file(
        tmp_path, name="ognivar-backup-20260101T000000Z-dddddddddddd.dump", age_hours=1
    )
    invalid = _write_retention_file(
        tmp_path,
        name="ognivar-backup-20240101T000000Z-eeeeeeeeeeee.dump",
        age_hours=5000,
        valid_manifest=False,
    )
    unrelated = tmp_path / "notes.txt"
    unrelated.write_text("operator notes", encoding="utf-8")

    dry_run = run_retention(backup_dir=tmp_path, keep_newest=2, min_age_hours=24)
    assert dry_run["dry_run"] is True
    assert dry_run["applied"] is False
    assert dry_run["valid_backups"] == 4
    assert dry_run["candidates"] == [old2.name, old1.name]
    for path in (old1, old2, old3, recent, invalid, unrelated):
        assert path.exists()

    applied = run_retention(backup_dir=tmp_path, apply=True, keep_newest=2, min_age_hours=24)
    assert applied["applied"] is True
    assert sorted(applied["deleted_artifacts"]) == sorted([old2.name, old1.name])
    assert not old1.exists()
    assert not old2.exists()
    assert not (tmp_path / f"{old1.name}.manifest.json").exists()
    assert old3.exists()
    assert recent.exists()
    assert invalid.exists()
    assert unrelated.exists()
    assert applied["preserved_unrelated"] == 1
    assert applied["preserved_invalid"] == 1
    assert applied["preserved_by_count"] == 2


def test_retention_never_deletes_newest_valid_backup(tmp_path):
    newest = _write_retention_file(
        tmp_path, name="ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump", age_hours=100
    )
    with pytest.raises(BackupError) as exc_info:
        run_retention(backup_dir=tmp_path, apply=True, keep_newest=0)
    assert exc_info.value.code == "invalid_retention_policy"
    result = run_retention(backup_dir=tmp_path, apply=True, keep_newest=1, min_age_hours=0)
    assert result["deleted_artifacts"] == []
    assert newest.exists()


def test_retention_rejects_symlink_directory(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("Symlinks are not available in this environment.")
    with pytest.raises(BackupError) as exc_info:
        run_retention(backup_dir=link)
    assert exc_info.value.code == "backup_directory_symlink_rejected"


def test_resolve_pg_tool_missing_is_safe(monkeypatch):
    monkeypatch.delenv("OGNIVAR_PG_DUMP", raising=False)
    monkeypatch.setenv("PATH", "")
    with pytest.raises(BackupError) as exc_info:
        _resolve_pg_tool("pg_dump")
    assert exc_info.value.code == "pg_tool_missing"
