from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit
from xml.sax.saxutils import escape

import pytest

from app import backup
from app.backup import (
    BackupError,
    DatabaseInspection,
    ToolInfo,
    ToolResult,
    create_backup,
    verify_backup,
)
from app.backup_config import BackupSettings, load_backup_settings, validate_backup_settings
from app.backup_crypto import (
    ENCRYPTION_FORMAT,
    BackupKeyRing,
    decrypt_backup_file,
    encrypt_backup_file,
    generate_backup_encryption_key,
    inspect_encrypted_header,
    parse_backup_encryption_key,
)
from app.backup_storage import (
    LocalBackupStorage,
    S3CompatibleStorage,
    build_backup_storage,
    manifest_name_for,
    validate_object_name,
)

SYNTHETIC_URL = "postgresql+psycopg://ognivar:synthetic_password@127.0.0.1:5432/ognivar_test"
BACKUP_ENV_VARS = (
    "OGNIVAR_BACKUP_STORAGE_BACKEND",
    "OGNIVAR_BACKUP_DIR",
    "OGNIVAR_BACKUP_S3_ENDPOINT",
    "OGNIVAR_BACKUP_S3_BUCKET",
    "OGNIVAR_BACKUP_S3_REGION",
    "OGNIVAR_BACKUP_S3_PREFIX",
    "OGNIVAR_BACKUP_S3_ACCESS_KEY",
    "OGNIVAR_BACKUP_S3_SECRET_KEY",
    "OGNIVAR_BACKUP_S3_SESSION_TOKEN",
    "OGNIVAR_BACKUP_S3_TIMEOUT_SECONDS",
    "OGNIVAR_BACKUP_ENCRYPTION_REQUIRED",
    "OGNIVAR_BACKUP_ENCRYPTION_KEY",
    "OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS",
    "OGNIVAR_BACKUP_SCHEDULE_ENABLED",
    "OGNIVAR_BACKUP_SCHEDULE_INTERVAL_MINUTES",
    "OGNIVAR_BACKUP_SOURCE_ENV",
    "OGNIVAR_BACKUP_TIMEOUT_SECONDS",
    "OGNIVAR_BACKUP_RETENTION_KEEP_NEWEST",
    "OGNIVAR_BACKUP_RETENTION_MIN_AGE_HOURS",
    "OGNIVAR_BACKUP_RETENTION_APPLY",
    "OGNIVAR_BACKUP_STATE_DIR",
    "OGNIVAR_BACKUP_ALERT_COOLDOWN_SECONDS",
)


def _clear_backup_env(monkeypatch) -> None:
    for name in BACKUP_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _s3_settings(**overrides) -> BackupSettings:
    values = {
        "storage_backend": "s3",
        "backup_dir": "./backups",
        "s3_endpoint": "https://s3.example.test:9000",
        "s3_bucket": "ognivar-test-bucket",
        "s3_region": "us-east-1",
        "s3_prefix": "ognivar",
        "s3_access_key": "synthetic-access-key",
        "s3_secret_key": "synthetic-secret-key-value",
        "encryption_key": generate_backup_encryption_key(),
    }
    values.update(overrides)
    return BackupSettings(**values)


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


def _patch_create_success(monkeypatch, payload: bytes = b"PGDMP synthetic archive payload") -> None:
    monkeypatch.setenv("OGNIVAR_BACKUP_SOURCE_ENV", "DATABASE_URL_UNPOOLED")
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", SYNTHETIC_URL)
    monkeypatch.setattr(backup, "inspect_database", lambda *args, **kwargs: _inspection())
    monkeypatch.setattr(
        backup,
        "_resolve_pg_tool",
        lambda name, override=None, timeout_seconds=10.0: ToolInfo(
            path=f"/fake/{name}", name=name, version="18.4", major=18
        ),
    )

    def fake_run_tool(args, *, env, timeout_seconds, tool_name, capture_stdout=False):
        if args[0] == "/fake/pg_dump":
            file_arg = next(item for item in args if item.startswith("--file="))
            Path(file_arg.split("=", 1)[1]).write_bytes(payload)
        return ToolResult(returncode=0, timed_out=False, stdout_size=len(payload), stderr_size=0)

    monkeypatch.setattr(backup, "_run_tool", fake_run_tool)
    monkeypatch.setattr(backup, "_pg_restore_list", lambda *args, **kwargs: (True, None))


def test_backup_key_parsing_rejects_invalid_values_without_echoing_key_material():
    raw = bytes(range(32))
    for encoded in (
        base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
        base64.b64encode(raw).decode("ascii"),
        raw.hex(),
    ):
        key = parse_backup_encryption_key("OGNIVAR_BACKUP_ENCRYPTION_KEY", encoded)
        assert len(key.key_bytes) == 32
        assert len(key.key_id) == 16
        assert encoded not in repr(key)

    for value, code in (
        ("", "backup_encryption_key_missing"),
        ("short", "backup_encryption_key_invalid"),
        ("a" * 32 + " ", "backup_encryption_key_invalid"),
        ("z" * 64, "backup_encryption_key_invalid"),
    ):
        with pytest.raises(BackupError) as exc_info:
            parse_backup_encryption_key("OGNIVAR_BACKUP_ENCRYPTION_KEY", value)
        assert exc_info.value.code == code
        if value.strip():
            assert value.strip() not in str(exc_info.value)


def test_backup_key_ring_requires_distinct_current_and_previous_keys():
    first = generate_backup_encryption_key()
    second = generate_backup_encryption_key()
    ring = BackupKeyRing.from_values(first, second)
    assert ring is not None
    assert len(ring.key_ids) == 2
    assert first not in repr(ring)
    assert second not in repr(ring)

    with pytest.raises(BackupError) as exc_info:
        BackupKeyRing.from_values("", second)
    assert exc_info.value.code == "backup_encryption_key_invalid"
    with pytest.raises(BackupError) as exc_info:
        BackupKeyRing.from_values(first, first)
    assert exc_info.value.code == "backup_encryption_key_invalid"
    assert BackupKeyRing.from_values("", "") is None


def test_streaming_encryption_roundtrip_multichunk_and_authenticated_failure_modes(tmp_path):
    ring = BackupKeyRing.from_values(generate_backup_encryption_key())
    assert ring is not None
    plaintext = bytes(range(256)) * 80
    source = tmp_path / "plaintext.dump"
    source.write_bytes(plaintext)
    encrypted = tmp_path / "encrypted.dump"
    metadata = encrypt_backup_file(source, encrypted, ring, chunk_size=4096)
    assert metadata["encryption_format"] == ENCRYPTION_FORMAT
    assert metadata["encryption_key_id"] == ring.current.key_id
    assert metadata["encrypted_plaintext_byte_size"] == len(plaintext)
    assert metadata["encrypted_plaintext_sha256"] == hashlib.sha256(plaintext).hexdigest()
    assert metadata["artifact_byte_size"] == encrypted.stat().st_size
    assert encrypted.read_bytes() != plaintext
    header = inspect_encrypted_header(encrypted)
    assert header["chunk_count"] > 1
    assert header["key_id"] == ring.current.key_id
    header_summary = {k: v for k, v in header.items() if k not in {"key_id", "header_bytes"}}
    assert ring.current.key_bytes.hex() not in json.dumps(header_summary)
    assert base64.b64encode(ring.current.key_bytes).decode("ascii") not in json.dumps(
        header_summary
    )

    decrypted = tmp_path / "decrypted.dump"
    result = decrypt_backup_file(encrypted, decrypted, ring)
    assert decrypted.read_bytes() == plaintext
    assert result["decrypted_byte_size"] == len(plaintext)
    if os.name != "nt":
        assert encrypted.stat().st_mode & 0o777 == 0o600
        assert decrypted.stat().st_mode & 0o777 == 0o600

    # Refuses to overwrite destination
    with pytest.raises(BackupError) as exc_info:
        decrypt_backup_file(encrypted, decrypted, ring)
    assert exc_info.value.code == "artifact_exists"

    # Missing or wrong key reports unavailable key and writes no plaintext output.
    with pytest.raises(BackupError) as exc_info:
        decrypt_backup_file(encrypted, tmp_path / "missing-key.dump", None)
    assert exc_info.value.code == "backup_encryption_key_unavailable"
    assert not (tmp_path / "missing-key.dump").exists()
    other = BackupKeyRing.from_values(generate_backup_encryption_key())
    with pytest.raises(BackupError) as exc_info:
        decrypt_backup_file(encrypted, tmp_path / "wrong-key.dump", other)
    assert exc_info.value.code == "backup_encryption_key_unavailable"
    assert not (tmp_path / "wrong-key.dump").exists()

    # Tampering one ciphertext byte fails authentication and removes partial output.
    tampered = tmp_path / "tampered.dump"
    tampered_bytes = bytearray(encrypted.read_bytes())
    tampered_bytes[-1] ^= 0x01
    tampered.write_bytes(bytes(tampered_bytes))
    with pytest.raises(BackupError) as exc_info:
        decrypt_backup_file(tampered, tmp_path / "tampered.out", ring)
    assert exc_info.value.code == "backup_encryption_authentication_failed"
    assert not (tmp_path / "tampered.out").exists()

    truncated = tmp_path / "truncated.dump"
    truncated.write_bytes(encrypted.read_bytes()[:-5])
    with pytest.raises(BackupError) as exc_info:
        decrypt_backup_file(truncated, tmp_path / "truncated.out", ring)
    assert exc_info.value.code == "backup_encryption_truncated"
    assert not (tmp_path / "truncated.out").exists()

    trailing = tmp_path / "trailing.dump"
    trailing.write_bytes(encrypted.read_bytes() + b"extra")
    with pytest.raises(BackupError) as exc_info:
        decrypt_backup_file(trailing, tmp_path / "trailing.out", ring)
    assert exc_info.value.code == "backup_encryption_trailing_data"
    assert not (tmp_path / "trailing.out").exists()


def test_encryption_key_rotation_keeps_previous_backup_recoverable(tmp_path):
    old = generate_backup_encryption_key()
    new = generate_backup_encryption_key()
    plaintext = b"PGDMP rotation payload" * 500
    source = tmp_path / "plain.dump"
    source.write_bytes(plaintext)
    encrypted = tmp_path / "old.dump"
    old_ring = BackupKeyRing.from_values(old)
    assert old_ring is not None
    encrypt_backup_file(source, encrypted, old_ring, chunk_size=4096)

    rotated = BackupKeyRing.from_values(new, old)
    assert rotated is not None
    output = tmp_path / "rotated.dump"
    decrypt_backup_file(encrypted, output, rotated)
    assert output.read_bytes() == plaintext

    new_only = BackupKeyRing.from_values(new)
    with pytest.raises(BackupError) as exc_info:
        decrypt_backup_file(encrypted, tmp_path / "new-only.dump", new_only)
    assert exc_info.value.code == "backup_encryption_key_unavailable"
    assert exc_info.value.details["key_id"] == old_ring.current.key_id


def test_backup_settings_defaults_env_overrides_and_secret_safety(monkeypatch, tmp_path):
    _clear_backup_env(monkeypatch)
    defaults = load_backup_settings()
    assert defaults.storage_backend == "local"
    assert defaults.schedule_enabled is False
    assert defaults.encryption_required is False
    assert defaults.retention_keep_newest == 3
    assert defaults.retention_apply is False

    key = generate_backup_encryption_key()
    monkeypatch.setenv("OGNIVAR_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "true")
    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_INTERVAL_MINUTES", "15")
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_REQUIRED", "true")
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", key)
    monkeypatch.setenv("OGNIVAR_BACKUP_RETENTION_APPLY", "yes")
    loaded = load_backup_settings()
    assert loaded.schedule_interval_seconds == 900
    assert loaded.encryption_required is True
    assert loaded.key_ring is not None
    assert loaded.retention_apply is True
    safe = loaded.without_secrets()
    assert key not in json.dumps(safe)
    assert key not in repr(loaded)
    assert "encryption_key" not in repr(loaded)

    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "not-a-bool")
    with pytest.raises(BackupError) as exc_info:
        load_backup_settings()
    assert exc_info.value.code == "invalid_backup_configuration"


def test_backup_settings_validation_rejects_unsafe_or_incomplete_configuration(
    monkeypatch, tmp_path
):
    _clear_backup_env(monkeypatch)
    cases = [
        (BackupSettings(storage_backend="ftp"), "invalid_backup_configuration"),
        (
            BackupSettings(encryption_required=True),
            "backup_encryption_key_missing",
        ),
        (
            BackupSettings(
                encryption_key=generate_backup_encryption_key(),
                encryption_key_previous=(generate_backup_encryption_key()),
            ),
            None,
        ),
        (BackupSettings(schedule_interval_seconds=0), "invalid_backup_configuration"),
        (BackupSettings(retention_keep_newest=0), "invalid_backup_configuration"),
        (BackupSettings(retention_min_age_hours=-1), "invalid_backup_configuration"),
        (BackupSettings(create_timeout_seconds=0), "invalid_backup_configuration"),
        (
            BackupSettings(
                storage_backend="s3",
                s3_endpoint="http://s3.example.test",
                s3_bucket="bucket",
                s3_access_key="a",
                s3_secret_key="synthetic-storage-secret-value",
                encryption_key=generate_backup_encryption_key(),
            ),
            "invalid_backup_configuration",
        ),
        (
            BackupSettings(
                storage_backend="s3",
                s3_endpoint="https://user:pass@s3.example.test",
                s3_bucket="bucket",
                s3_access_key="a",
                s3_secret_key="synthetic-storage-secret-value",
                encryption_key=generate_backup_encryption_key(),
            ),
            "invalid_backup_configuration",
        ),
        (
            BackupSettings(
                storage_backend="s3",
                s3_endpoint="https://s3.example.test",
                s3_bucket="bad_bucket",
                s3_access_key="a",
                s3_secret_key="synthetic-storage-secret-value",
                encryption_key=generate_backup_encryption_key(),
            ),
            "invalid_backup_configuration",
        ),
        (
            BackupSettings(
                storage_backend="s3",
                s3_endpoint="https://s3.example.test",
                s3_bucket="bucket",
                s3_access_key="a",
                s3_secret_key="synthetic-storage-secret-value",
            ),
            "backup_encryption_required_for_object_storage",
        ),
        (
            BackupSettings(
                storage_backend="s3",
                s3_endpoint="https://s3.example.test",
                s3_bucket="bucket",
                s3_access_key="",
                s3_secret_key="",
                encryption_key=generate_backup_encryption_key(),
            ),
            "invalid_backup_configuration",
        ),
        (BackupSettings(source_env="BAD-NAME"), "invalid_backup_configuration"),
        (BackupSettings(schedule_interval_seconds=604801), "invalid_backup_configuration"),
        (BackupSettings(retention_keep_newest=1001), "invalid_backup_configuration"),
        (BackupSettings(retention_min_age_hours=87601), "invalid_backup_configuration"),
        (BackupSettings(retention_min_age_hours=float("nan")), "invalid_backup_configuration"),
        (BackupSettings(create_timeout_seconds=3601), "invalid_backup_configuration"),
        (BackupSettings(s3_timeout_seconds=0), "invalid_backup_configuration"),
        (BackupSettings(s3_timeout_seconds=601), "invalid_backup_configuration"),
        (BackupSettings(s3_timeout_seconds=float("inf")), "invalid_backup_configuration"),
        (BackupSettings(alert_cooldown_seconds=-1), "invalid_backup_configuration"),
        (BackupSettings(alert_cooldown_seconds=86401), "invalid_backup_configuration"),
        (BackupSettings(schedule_interval_seconds=True), "invalid_backup_configuration"),
        (BackupSettings(retention_keep_newest="3"), "invalid_backup_configuration"),
        (BackupSettings(backup_dir=None), "invalid_backup_configuration"),
        (BackupSettings(state_dir=None), "invalid_backup_configuration"),
    ]
    for settings, expected_code in cases:
        if expected_code is None:
            validated = validate_backup_settings(settings)
            assert validated.key_ring is not None
            continue
        with pytest.raises(BackupError) as exc_info:
            validate_backup_settings(settings)
        assert exc_info.value.code == expected_code
        if settings.s3_secret_key:
            assert settings.s3_secret_key not in str(exc_info.value)


def test_local_storage_validates_object_names_and_rejects_unsafe_paths(tmp_path):
    storage = LocalBackupStorage(tmp_path)
    storage.prepare()
    good = "ognivar-backup-20260101T000000Z-abcdef123456.dump"
    assert validate_object_name(good, manifest_allowed=False) == good
    assert validate_object_name(manifest_name_for(good)) == manifest_name_for(good)
    for bad in (
        "",
        "../escape.dump",
        "subdir/file.dump",
        "ognivar-backup-20260101T000000Z-abcdef123456.dump/../x",
        "notes.txt",
        "ognivar-backup-20260101T000000Z-abcdef123456.dump\x00",
    ):
        with pytest.raises(BackupError):
            validate_object_name(bad)
    with pytest.raises(BackupError) as exc_info:
        storage.artifact_metadata("../outside.dump")
    assert exc_info.value.code in {"invalid_backup_object_name", "unsafe_backup_path"}


def test_local_storage_publish_rollback_overwrite_and_symlink_protection(tmp_path):
    directory = tmp_path / "backups"
    storage = LocalBackupStorage(directory)
    storage.prepare()
    artifact = tmp_path / "stage.dump"
    manifest = tmp_path / "stage.manifest.json"
    artifact.write_bytes(b"payload")
    manifest_bytes = b'{"manifest":true}'
    manifest.write_bytes(manifest_bytes)
    name = "ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump"
    manifest_name = manifest_name_for(name)
    sha = hashlib.sha256(b"payload").hexdigest()

    published = storage.publish_pair(
        artifact,
        manifest,
        name,
        manifest_name,
        expected_artifact_sha256=sha,
        expected_artifact_byte_size=7,
    )
    assert published["backend"] == "local"
    assert published["artifact_sha256_verified"] is True
    assert storage.read_manifest_bytes(manifest_name) == manifest_bytes
    assert storage.artifact_metadata(name)["sha256"] == sha
    assert (
        storage.verify_published(
            name, manifest_name, expected_artifact_sha256=sha, expected_artifact_byte_size=7
        )["valid"]
        is True
    )

    # Collision refuses overwrite and preserves existing content.
    with pytest.raises(BackupError) as exc_info:
        storage.publish_pair(
            artifact,
            manifest,
            name,
            manifest_name,
            expected_artifact_sha256=sha,
            expected_artifact_byte_size=7,
        )
    assert exc_info.value.code == "artifact_exists"
    assert (directory / name).read_bytes() == b"payload"

    # Rollback removes published artifact/manifest if second publication fails.
    calls = []

    def failing_publish(source: Path, target: Path) -> None:
        calls.append(target.name)
        if target.name.endswith(".manifest.json"):
            raise BackupError("atomic_finalize_unavailable", "simulated failure")
        target.write_bytes(source.read_bytes())

    second_name = "ognivar-backup-20260101T000001Z-bbbbbbbbbbbb.dump"
    rollback_dir = tmp_path / "rollback"
    rollback_storage = LocalBackupStorage(rollback_dir, atomic_publish=failing_publish)
    rollback_storage.prepare()
    artifact.write_bytes(b"payload")
    manifest.write_bytes(manifest_bytes)
    with pytest.raises(BackupError):
        rollback_storage.publish_pair(
            artifact,
            manifest,
            second_name,
            manifest_name_for(second_name),
            expected_artifact_sha256=sha,
            expected_artifact_byte_size=7,
        )
    assert len(calls) == 2
    assert not (rollback_dir / second_name).exists()
    assert not (rollback_dir / manifest_name_for(second_name)).exists()

    # Symlinks are refused for reading and deletion.
    link = directory / "ognivar-backup-20260101T000002Z-cccccccccccc.dump"
    target = tmp_path / "outside.dump"
    target.write_bytes(b"outside")
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("Symlinks are not available in this environment.")
    with pytest.raises(BackupError) as exc_info:
        storage.artifact_metadata(link.name)
    assert exc_info.value.code in {"artifact_symlink_rejected", "unsafe_backup_path"}
    with pytest.raises(BackupError) as exc_info:
        storage.delete_object(link.name)
    assert exc_info.value.code == "unsafe_backup_path"
    assert target.exists()


def test_local_storage_rejects_symlinked_backup_root_for_all_operations(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("Symlinks are not available in this environment.")
    name = "ognivar-backup-20260101T000000Z-abcdabcdabcd.dump"
    manifest_name = manifest_name_for(name)
    (real / name).write_bytes(b"payload")
    (real / manifest_name).write_bytes(b'{"manifest":true}')
    storage = LocalBackupStorage(link)
    operations = (
        lambda: storage.target_exists(name, manifest_name),
        lambda: storage.read_manifest_bytes(manifest_name),
        lambda: storage.artifact_metadata(name),
        lambda: storage.local_artifact_path(name),
        lambda: storage.download_artifact(name, tmp_path / "copy.dump"),
        lambda: storage.download_manifest(manifest_name, tmp_path / "copy.manifest.json"),
        lambda: storage.delete_object(name),
        lambda: storage.verify_published(
            name,
            manifest_name,
            expected_artifact_sha256=hashlib.sha256(b"payload").hexdigest(),
            expected_artifact_byte_size=7,
        ),
    )
    for operation in operations:
        with pytest.raises(BackupError) as exc_info:
            operation()
        assert exc_info.value.code == "backup_directory_symlink_rejected"
    assert (real / name).exists()
    assert not (tmp_path / "copy.dump").exists()
    assert not (tmp_path / "copy.manifest.json").exists()


class FakeS3:
    def __init__(self, *, page_size: int = 1000) -> None:
        self.objects: dict[str, bytes] = {}
        self.requests: list[tuple[str, str, dict[str, str], bytes | None]] = []
        self.fail_put_on_call: int | None = None
        self.fail_put_status = 500
        self.fail_get_status: int | None = None
        self.fail_head_status: int | None = None
        self.transport_error: Exception | None = None
        self.put_calls = 0
        self.page_size = page_size
        self.corrupt_etag = False
        self.etag_override: str | None = None
        self.omit_headers: set[str] = set()

    @staticmethod
    def _md5(data: bytes) -> str:
        return hashlib.md5(data).hexdigest()

    def __call__(self, method, request_target, headers, body):
        self.requests.append((method, request_target, dict(headers), body))
        if self.transport_error is not None:
            raise self.transport_error
        parsed = urlsplit(request_target)
        path = unquote(parsed.path)
        query = parse_qs(parsed.query)
        assert path == "/ognivar-test-bucket" or path.startswith("/ognivar-test-bucket/")
        if method == "GET" and query.get("list-type") == ["2"]:
            return self._list(query)
        if self.fail_head_status is not None and method == "HEAD":
            return self.fail_head_status, {}, b""
        if method == "PUT":
            self.put_calls += 1
            if self.fail_put_on_call == self.put_calls:
                return self.fail_put_status, {}, b""
            self.objects[path] = body or b""
            data = self.objects[path]
            response_headers = {
                "content-length": str(len(data)),
                "etag": (
                    self.etag_override
                    if self.etag_override is not None
                    else '"' + ("0" * 32 if self.corrupt_etag else self._md5(data)) + '"'
                ),
                "x-amz-checksum-sha256": base64.b64encode(hashlib.sha256(data).digest()).decode(),
            }
            return 200, response_headers, b""
        if method == "HEAD":
            if path not in self.objects:
                return 404, {}, b""
            data = self.objects[path]
            response_headers = {
                "content-length": str(len(data)),
                "etag": (
                    self.etag_override
                    if self.etag_override is not None
                    else '"' + ("0" * 32 if self.corrupt_etag else self._md5(data)) + '"'
                ),
                "x-amz-checksum-sha256": base64.b64encode(hashlib.sha256(data).digest()).decode(),
            }
            for name in self.omit_headers:
                response_headers.pop(name, None)
            return 200, response_headers, b""
        if method == "GET":
            if self.fail_get_status is not None:
                return self.fail_get_status, {}, b""
            if path not in self.objects:
                return 404, {}, b""
            data = self.objects[path]
            return 200, {"content-length": str(len(data))}, data
        if method == "DELETE":
            if path not in self.objects:
                return 404, {}, b""
            del self.objects[path]
            return 204, {}, b""
        return 405, {}, b""

    def _list(self, query):
        prefix = query.get("prefix", [""])[0]
        token = int(query.get("continuation-token", ["0"])[0])
        keys = sorted(
            path[len("/ognivar-test-bucket/") :]
            for path in self.objects
            if path[len("/ognivar-test-bucket/") :].startswith(prefix)
        )
        page = keys[token : token + self.page_size]
        is_truncated = token + self.page_size < len(keys)
        contents = "".join(
            f"<Contents><Key>{escape(key)}</Key>"
            f"<Size>{len(self.objects['/ognivar-test-bucket/' + key])}</Size></Contents>"
            for key in page
        )
        next_token = (
            f"<NextContinuationToken>{token + self.page_size}</NextContinuationToken>"
            if is_truncated
            else ""
        )
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f"<IsTruncated>{'true' if is_truncated else 'false'}</IsTruncated>"
            f"{next_token}{contents}</ListBucketResult>"
        ).encode()
        return 200, {"content-type": "application/xml"}, xml

    def objects_paths(self):
        return [path[len("/ognivar-test-bucket/") :] for path in self.objects]


def test_s3_compatible_storage_publish_verify_list_download_delete(tmp_path):
    settings = _s3_settings()
    fake = FakeS3(page_size=1)
    storage = S3CompatibleStorage(settings, transport=fake)
    assert storage.backend_name == "s3"
    storage.prepare() if hasattr(storage, "prepare") else None
    artifact = tmp_path / "artifact.dump"
    manifest = tmp_path / "artifact.manifest.json"
    artifact.write_bytes(b"encrypted synthetic backup bytes" * 10)
    manifest.write_bytes(b'{"manifest":true}')
    name = "ognivar-backup-20260101T000000Z-dddddddddddd.dump"
    manifest_name = manifest_name_for(name)
    sha = hashlib.sha256(artifact.read_bytes()).hexdigest()

    result = storage.publish_pair(
        artifact,
        manifest,
        name,
        manifest_name,
        expected_artifact_sha256=sha,
        expected_artifact_byte_size=artifact.stat().st_size,
    )
    assert result["backend"] == "s3"
    assert result["artifact_size_verified"] is True
    assert result["artifact_sha256_verified"] is True
    serialized_requests = repr(
        [(method, target, headers, body) for method, target, headers, body in fake.requests]
    )
    assert "synthetic-secret-key-value" not in serialized_requests
    signed_headers = [headers for method, _, headers, _ in fake.requests if method == "PUT"]
    assert all(
        headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=synthetic-access-key/")
        for headers in signed_headers
    )
    assert all("x-amz-content-sha256" in headers for headers in signed_headers)
    assert storage.target_exists(name, manifest_name) is True
    assert storage.read_manifest_bytes(manifest_name) == b'{"manifest":true}'
    assert storage.artifact_metadata(name)["sha256"] == sha
    downloaded = tmp_path / "downloaded.dump"
    storage.download_artifact(name, downloaded)
    assert downloaded.read_bytes() == artifact.read_bytes()
    downloaded_manifest = tmp_path / "downloaded.manifest.json"
    storage.download_manifest(manifest_name, downloaded_manifest)
    assert downloaded_manifest.read_bytes() == manifest.read_bytes()

    entries = {entry.name: entry for entry in storage.list_entries()}
    assert set(entries) == {name, manifest_name}
    assert entries[name].byte_size == artifact.stat().st_size

    storage.delete_object(manifest_name)
    storage.delete_object(name)
    assert not storage.target_exists(name, manifest_name)
    with pytest.raises(BackupError) as exc_info:
        storage.delete_object(name)
    assert exc_info.value.code == "retention_delete_failed"


def test_s3_compatible_storage_refuses_overwrite_and_rolls_back_failed_publish(tmp_path):
    settings = _s3_settings()
    fake = FakeS3()
    storage = S3CompatibleStorage(settings, transport=fake)
    artifact = tmp_path / "artifact.dump"
    manifest = tmp_path / "artifact.manifest.json"
    artifact.write_bytes(b"payload")
    manifest.write_bytes(b'{"manifest":true}')
    name = "ognivar-backup-20260101T000000Z-eeeeeeeeeeee.dump"
    manifest_name = manifest_name_for(name)
    sha = hashlib.sha256(b"payload").hexdigest()
    storage.publish_pair(
        artifact,
        manifest,
        name,
        manifest_name,
        expected_artifact_sha256=sha,
        expected_artifact_byte_size=7,
    )
    with pytest.raises(BackupError) as exc_info:
        storage.publish_pair(
            artifact,
            manifest,
            name,
            manifest_name,
            expected_artifact_sha256=sha,
            expected_artifact_byte_size=7,
        )
    assert exc_info.value.code == "artifact_exists"

    # Manifest upload failure removes the already uploaded artifact.
    fake2 = FakeS3()
    fake2.fail_put_on_call = 2
    storage2 = S3CompatibleStorage(settings, transport=fake2)
    other = "ognivar-backup-20260101T000001Z-ffffffffffff.dump"
    with pytest.raises(BackupError) as exc_info:
        storage2.publish_pair(
            artifact,
            manifest,
            other,
            manifest_name_for(other),
            expected_artifact_sha256=sha,
            expected_artifact_byte_size=7,
        )
    assert exc_info.value.code == "backup_storage_unavailable"
    assert fake2.objects == {}

    # Verification failure after both PUTs rolls back both objects.
    fake3 = FakeS3()
    fake3.corrupt_etag = True
    fake3.omit_headers = {"x-amz-checksum-sha256"}
    storage3 = S3CompatibleStorage(settings, transport=fake3)
    with pytest.raises(BackupError) as exc_info:
        storage3.publish_pair(
            artifact,
            manifest,
            other,
            manifest_name_for(other),
            expected_artifact_sha256=sha,
            expected_artifact_byte_size=7,
        )
    assert exc_info.value.code == "backup_upload_verification_failed"
    assert fake3.objects == {}


def test_s3_compatible_storage_sanitizes_errors_and_validates_manifest_size(tmp_path):
    settings = _s3_settings()
    fake = FakeS3()
    fake.transport_error = OSError("network down for synthetic-secret-key-value")
    storage = S3CompatibleStorage(settings, transport=fake)
    with pytest.raises(BackupError) as exc_info:
        storage.target_exists(
            "ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump",
            "ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump.manifest.json",
        )
    assert exc_info.value.code == "backup_storage_unavailable"
    assert "synthetic-secret-key-value" not in json.dumps(exc_info.value.to_dict())

    fake.transport_error = None
    fake.fail_head_status = 403
    with pytest.raises(BackupError) as exc_info:
        storage.verify_published(
            "ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump",
            "ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump.manifest.json",
            expected_artifact_sha256="0" * 64,
            expected_artifact_byte_size=1,
        )
    assert exc_info.value.code == "backup_storage_access_denied"

    fake.fail_head_status = None
    fake.fail_get_status = 500
    with pytest.raises(BackupError) as exc_info:
        storage.read_manifest_bytes(
            "ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump.manifest.json"
        )
    assert exc_info.value.code == "backup_storage_unavailable"

    fake.fail_get_status = None
    fake.objects[
        "/ognivar-test-bucket/ognivar/ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump.manifest.json"
    ] = b"x" * 65537
    with pytest.raises(BackupError) as exc_info:
        storage.read_manifest_bytes(
            "ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump.manifest.json"
        )
    assert exc_info.value.code == "manifest_too_large"


def test_s3_verification_fails_closed_and_reads_back_for_opaque_etags(tmp_path):
    settings = _s3_settings()
    fake = FakeS3()
    storage = S3CompatibleStorage(settings, transport=fake)
    artifact = tmp_path / "artifact.dump"
    manifest = tmp_path / "artifact.manifest.json"
    artifact.write_bytes(b"encrypted synthetic backup bytes" * 10)
    manifest.write_bytes(b'{"manifest":true}')
    name = "ognivar-backup-20260101T000001Z-aaaaaaaaaaaa.dump"
    manifest_name = manifest_name_for(name)
    artifact_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
    artifact_md5 = hashlib.md5(artifact.read_bytes(), usedforsecurity=False).hexdigest()
    manifest_md5 = hashlib.md5(manifest.read_bytes(), usedforsecurity=False).hexdigest()
    storage.publish_pair(
        artifact,
        manifest,
        name,
        manifest_name,
        expected_artifact_sha256=artifact_sha,
        expected_artifact_byte_size=artifact.stat().st_size,
    )
    fake.etag_override = '"0123456789abcdef-2"'
    fake.omit_headers = {"x-amz-checksum-sha256"}
    readback = storage.verify_published(
        name,
        manifest_name,
        expected_artifact_sha256=artifact_sha,
        expected_artifact_byte_size=artifact.stat().st_size,
        expected_manifest_byte_size=manifest.stat().st_size,
        expected_manifest_md5=manifest_md5,
        expected_artifact_md5=artifact_md5,
    )
    assert readback["valid"] is True
    assert readback["artifact_sha256_verified"] is True
    assert readback["checksum_verified"] is True
    assert readback["method"] == "head_object_metadata_with_readback"

    retention_check = storage.verify_published(
        name,
        manifest_name,
        expected_artifact_sha256=artifact_sha,
        expected_artifact_byte_size=artifact.stat().st_size,
    )
    assert retention_check["valid"] is True
    assert retention_check["artifact_sha256_verified"] is True

    object_path = f"/ognivar-test-bucket/ognivar/{name}"
    original_bytes = fake.objects[object_path]
    corrupted = bytearray(original_bytes)
    corrupted[0] ^= 0xFF
    fake.objects[object_path] = bytes(corrupted)
    changed = storage.verify_published(
        name,
        manifest_name,
        expected_artifact_sha256=artifact_sha,
        expected_artifact_byte_size=artifact.stat().st_size,
    )
    assert changed["valid"] is False
    assert changed["artifact_sha256_verified"] is False
    assert changed["checksum_verified"] is False
    fake.objects[object_path] = original_bytes

    manifest_path = f"/ognivar-test-bucket/ognivar/{manifest_name}"
    fake.objects[manifest_path] = b'{"manifest":false}'
    changed_manifest = storage.verify_published(
        name,
        manifest_name,
        expected_artifact_sha256=artifact_sha,
        expected_artifact_byte_size=artifact.stat().st_size,
        expected_manifest_byte_size=manifest.stat().st_size,
        expected_manifest_md5=manifest_md5,
        expected_artifact_md5=artifact_md5,
    )
    assert changed_manifest["valid"] is False
    assert changed_manifest["manifest_checksum_ok"] is False
    fake.objects[manifest_path] = manifest.read_bytes()

    fake.omit_headers = set()
    fake.etag_override = None
    wrong_sha = "0" * 64
    mismatch = storage.verify_published(
        name,
        manifest_name,
        expected_artifact_sha256=wrong_sha,
        expected_artifact_byte_size=artifact.stat().st_size,
        expected_manifest_byte_size=manifest.stat().st_size,
        expected_manifest_md5=manifest_md5,
        expected_artifact_md5=artifact_md5,
    )
    assert mismatch["valid"] is False
    assert mismatch["artifact_sha256_verified"] is False
    assert mismatch["checksum_verified"] is False


def test_s3_build_storage_requires_configuration_and_local_is_default(tmp_path):
    _clear_backup_env(None) if False else None
    local = build_backup_storage(BackupSettings(backup_dir=str(tmp_path)))
    assert isinstance(local, LocalBackupStorage)
    assert local.backend_name == "local"
    s3 = build_backup_storage(_s3_settings())
    assert isinstance(s3, S3CompatibleStorage)
    with pytest.raises(BackupError) as exc_info:
        build_backup_storage(BackupSettings(storage_backend="unknown"))
    assert exc_info.value.code == "invalid_backup_configuration"


def test_encrypted_backup_manifest_verification_rotation_and_storage_metadata(
    tmp_path, monkeypatch
):
    _clear_backup_env(monkeypatch)
    _patch_create_success(monkeypatch, payload=b"PGDMP encrypted backup content" * 120)
    old_key = generate_backup_encryption_key()
    new_key = generate_backup_encryption_key()
    directory = tmp_path / "backups"
    settings = BackupSettings(
        backup_dir=str(directory),
        encryption_required=True,
        encryption_key=old_key,
    )
    created = create_backup(settings=settings)
    assert created["status"] == "created"
    assert created["encrypted"] is True
    assert created["encryption_key_id"] == BackupKeyRing.from_values(old_key).current.key_id
    assert created["verification"]["valid"] is True
    artifact = directory / created["artifact_name"]
    manifest_path = directory / created["manifest_name"]
    manifest_text = manifest_path.read_text(encoding="utf-8")
    manifest = json.loads(manifest_text)
    assert manifest["manifest_format_version"] == 2
    assert manifest["encryption_key_id"] == created["encryption_key_id"]
    assert old_key not in manifest_text
    assert b"PGDMP encrypted backup content" not in artifact.read_bytes()

    verify_report = verify_backup(artifact, key_ring=BackupKeyRing.from_values(old_key))
    assert verify_report["valid"] is True
    assert verify_report["encrypted"] is True
    assert verify_report["checks"]["encryption_authenticated"] is True
    assert verify_report["checks"]["plaintext_checksum_matches"] is True
    assert verify_report["checks"]["artifact_size_matches"] is True
    assert "PGDMP encrypted backup content" not in json.dumps(verify_report)
    assert verify_report["metadata"]["encryption_key_id"] == created["encryption_key_id"]

    # Rotation ring using new current key and old previous key verifies old artifact.
    rotated_ring = BackupKeyRing.from_values(new_key, old_key)
    rotated_report = verify_backup(artifact, key_ring=rotated_ring)
    assert rotated_report["valid"] is True
    assert rotated_report["checks"]["encryption_key_available"] is True

    # Without matching key verification fails cleanly and does not emit plaintext.
    missing_report = verify_backup(artifact, key_ring=BackupKeyRing.from_values(new_key))
    assert missing_report["valid"] is False
    assert missing_report["checks"]["encryption_key_available"] is False
    assert any(
        error["code"] == "backup_encryption_key_unavailable" for error in missing_report["errors"]
    )

    # Tampered encrypted artifact fails verification.
    tampered_bytes = bytearray(artifact.read_bytes())
    tampered_bytes[-2] ^= 0x80
    artifact.write_bytes(bytes(tampered_bytes))
    tampered_report = verify_backup(artifact, key_ring=BackupKeyRing.from_values(old_key))
    assert tampered_report["valid"] is False
    assert tampered_report["checks"]["sha256_matches"] is False
    assert tampered_report["checks"]["encryption_authenticated"] is False


def test_encrypted_local_backup_stages_plaintext_outside_destination(tmp_path, monkeypatch):
    _clear_backup_env(monkeypatch)
    marker = b"PGDMP SYNTHETIC_PLAINTEXT_STAGING_MARKER " * 64
    payload = b"PGDMP " + marker
    _patch_create_success(monkeypatch, payload=payload)
    key = generate_backup_encryption_key()
    directory = tmp_path / "backups"
    directory.mkdir()
    original_run_tool = backup._run_tool
    dump_staging_directories: list[Path] = []

    def observing_run_tool(args, **kwargs):
        if args[0] == "/fake/pg_dump":
            file_arg = next(item for item in args if item.startswith("--file="))
            dump_path = Path(file_arg.split("=", 1)[1])
            dump_staging_directories.append(dump_path.parent)
            assert dump_path.parent.resolve() != directory.resolve()
            assert list(directory.iterdir()) == []
        return original_run_tool(args, **kwargs)

    monkeypatch.setattr(backup, "_run_tool", observing_run_tool)
    storage = LocalBackupStorage(directory)
    observed_publish: dict[str, object] = {}
    original_publish = storage.publish_pair

    def observing_publish(
        artifact_path,
        manifest_path,
        artifact_name,
        manifest_name,
        *,
        expected_artifact_sha256,
        expected_artifact_byte_size,
    ):
        observed_publish["artifact_path"] = artifact_path
        observed_publish["artifact_bytes"] = artifact_path.read_bytes()
        observed_publish["manifest_path"] = manifest_path
        return original_publish(
            artifact_path,
            manifest_path,
            artifact_name,
            manifest_name,
            expected_artifact_sha256=expected_artifact_sha256,
            expected_artifact_byte_size=expected_artifact_byte_size,
        )

    monkeypatch.setattr(storage, "publish_pair", observing_publish)
    settings = BackupSettings(
        backup_dir=str(directory),
        encryption_required=True,
        encryption_key=key,
    )
    created = create_backup(settings=settings, storage=storage)
    assert created["status"] == "created"
    assert created["encrypted"] is True
    assert len(dump_staging_directories) == 1
    publish_artifact_path = observed_publish["artifact_path"]
    publish_manifest_path = observed_publish["manifest_path"]
    assert isinstance(publish_artifact_path, Path)
    assert isinstance(publish_manifest_path, Path)
    assert publish_artifact_path.parent.resolve() == directory.resolve()
    assert publish_artifact_path.name.endswith(".partial")
    assert publish_manifest_path.parent.resolve() == directory.resolve()
    assert marker not in observed_publish["artifact_bytes"]
    remaining = sorted(path.name for path in directory.iterdir())
    assert remaining == sorted([created["artifact_name"], created["manifest_name"]])
    for path in directory.iterdir():
        assert marker not in path.read_bytes()
    assert key not in json.dumps(created)
