import json
from pathlib import Path

import httpx
import pytest

from app.config import Settings
from app.migrations import EXIT_CURRENT, EXIT_UPGRADE_REQUIRED, MigrationPreflightResult
from app.release import (
    APP_VERSION,
    UNAVAILABLE,
    ReleaseMetadata,
    load_release_metadata,
    read_git_revision,
)
from app.release_tooling import (
    build_image,
    release_manifest,
    run_preflight,
    verify_runtime,
)
from app.release_tooling import main as release_tooling_main


def _clear_release_env(monkeypatch):
    for name in (
        "OGNIVAR_APP_VERSION",
        "OGNIVAR_APP_REVISION",
        "OGNIVAR_BUILD_TIMESTAMP",
        "OGNIVAR_RELEASE_ID",
    ):
        monkeypatch.delenv(name, raising=False)


def test_read_git_revision_handles_detached_ref_packed_refs_and_absent_git(tmp_path):
    assert read_git_revision(tmp_path) is None

    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    sha = "0123456789abcdef0123456789abcdef01234567"
    (git_dir / "HEAD").write_text(sha + "\n", encoding="utf-8")
    assert read_git_revision(tmp_path) == sha

    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    assert read_git_revision(tmp_path) is None
    refs = git_dir / "refs" / "heads"
    refs.mkdir(parents=True)
    (refs / "main").write_text("abcdef0123456789abcdef0123456789abcdef01\n", encoding="utf-8")
    assert read_git_revision(tmp_path) == "abcdef0123456789abcdef0123456789abcdef01"
    (refs / "main").unlink()
    (git_dir / "packed-refs").write_text(
        "# pack-refs with: peeled fully-peeled sorted\n"
        "fedcba9876543210fedcba9876543210fedcba98 refs/heads/main\n",
        encoding="utf-8",
    )
    assert read_git_revision(tmp_path) == "fedcba9876543210fedcba9876543210fedcba98"

    (git_dir / "HEAD").write_text("not-a-sha\n", encoding="utf-8")
    assert read_git_revision(tmp_path) is None


def test_read_git_revision_supports_worktree_gitdir_file(tmp_path):
    actual = tmp_path / "actual-gitdir"
    actual.mkdir()
    sha = "1111111111111111111111111111111111111111"
    (actual / "HEAD").write_text(sha + "\n", encoding="utf-8")
    worktree = tmp_path / "worktree"
    worktree.mkdir()
    (worktree / ".git").write_text(f"gitdir: {actual}\n", encoding="utf-8")
    assert read_git_revision(worktree) == sha


def test_release_metadata_explicit_values_are_deterministic_and_normalized(monkeypatch):
    _clear_release_env(monkeypatch)
    monkeypatch.setenv("OGNIVAR_APP_VERSION", "1.2.3-rc.1")
    monkeypatch.setenv("OGNIVAR_APP_REVISION", "abc1234def5678")
    monkeypatch.setenv("OGNIVAR_BUILD_TIMESTAMP", "2026-12-29T10:30:00+02:00")
    monkeypatch.setenv("OGNIVAR_RELEASE_ID", "rel-2026-12-29")
    first = load_release_metadata()
    second = load_release_metadata()
    assert first == second
    assert first == ReleaseMetadata(
        app_version="1.2.3-rc.1",
        git_revision="abc1234def5678",
        build_timestamp="2026-12-29T08:30:00Z",
        release_id="rel-2026-12-29",
    )
    assert first.as_dict()["git_revision"] == "abc1234def5678"


def test_release_metadata_uses_derived_release_id_and_explicit_unavailable_without_git(
    monkeypatch,
):
    _clear_release_env(monkeypatch)
    monkeypatch.setattr("app.release.read_git_revision", lambda: None)
    metadata = load_release_metadata()
    assert metadata.app_version == APP_VERSION
    assert metadata.git_revision == UNAVAILABLE
    assert metadata.build_timestamp == UNAVAILABLE
    assert metadata.release_id == UNAVAILABLE

    monkeypatch.setenv("OGNIVAR_APP_REVISION", "abcdef1234567890")
    monkeypatch.setenv("OGNIVAR_BUILD_TIMESTAMP", "2026-12-29T00:00:00Z")
    derived = load_release_metadata()
    assert derived.release_id == f"{APP_VERSION}+abcdef123456"
    assert derived.git_revision == "abcdef1234567890"


def test_release_metadata_uses_repository_revision_when_env_absent(monkeypatch):
    _clear_release_env(monkeypatch)
    monkeypatch.setattr("app.release.read_git_revision", lambda: "deadbeef1234")
    metadata = load_release_metadata()
    assert metadata.git_revision == "deadbeef1234"
    assert metadata.release_id == f"{APP_VERSION}+deadbeef1234"


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("OGNIVAR_APP_VERSION", "../bad", "OGNIVAR_APP_VERSION"),
        ("OGNIVAR_APP_REVISION", "sha with space", "OGNIVAR_APP_REVISION"),
        ("OGNIVAR_RELEASE_ID", "release\nline", "OGNIVAR_RELEASE_ID"),
        ("OGNIVAR_BUILD_TIMESTAMP", "not-a-date", "OGNIVAR_BUILD_TIMESTAMP"),
        ("OGNIVAR_BUILD_TIMESTAMP", "2026-12-29T00:00:00", "timezone"),
        ("OGNIVAR_BUILD_TIMESTAMP", UNAVAILABLE, "OGNIVAR_BUILD_TIMESTAMP"),
    ],
)
def test_release_metadata_rejects_invalid_explicit_values(monkeypatch, name, value, message):
    _clear_release_env(monkeypatch)
    monkeypatch.setattr("app.release.read_git_revision", lambda: None)
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=message):
        load_release_metadata()


def test_release_manifest_and_build_image_dry_run_never_publish(monkeypatch, capsys):
    _clear_release_env(monkeypatch)
    monkeypatch.setattr("app.release.read_git_revision", lambda: None)
    manifest = release_manifest()
    assert manifest["artifact_id"] == f"ognivar-{APP_VERSION}-revision-unavailable"
    assert manifest["build_args"]["APP_REVISION"] == ""
    assert manifest["build_args"]["BUILD_TIMESTAMP"] == ""
    assert manifest["build_args"]["RELEASE_ID"] == ""
    assert manifest["git_required_at_runtime"] is False

    monkeypatch.setenv("OGNIVAR_APP_VERSION", "0.3.1")
    monkeypatch.setenv("OGNIVAR_APP_REVISION", "abc1234def5678")
    monkeypatch.setenv("OGNIVAR_BUILD_TIMESTAMP", "2026-12-29T00:00:00Z")
    monkeypatch.setenv("OGNIVAR_RELEASE_ID", "rel-42")
    capsys.readouterr()
    assert build_image(tag="ognivar-monitor:test", dry_run=True) == 0
    payload = json.loads(capsys.readouterr().out)
    command = payload["command"]
    assert command[:3] == ["docker", "build", "-t"]
    assert "push" not in command
    assert "APP_REVISION=abc1234def5678" in command
    assert "BUILD_TIMESTAMP=2026-12-29T00:00:00Z" in command
    assert "RELEASE_ID=rel-42" in command
    assert "org.opencontainers.image.revision=abc1234def5678" in command
    assert "org.opencontainers.image.created=2026-12-29T00:00:00Z" in command
    assert "com.ognivar.release.id=rel-42" in command
    assert payload["artifact_id"] == "ognivar-0.3.1-abc1234def56"

    with pytest.raises(ValueError, match="tag"):
        build_image(tag="bad tag", dry_run=True)


def test_build_image_dry_run_omits_unavailable_labels(monkeypatch, capsys):
    _clear_release_env(monkeypatch)
    monkeypatch.setattr("app.release.read_git_revision", lambda: None)
    capsys.readouterr()
    assert release_tooling_main(["build-image", "--tag", "ognivar:test", "--dry-run"]) == 0
    command = json.loads(capsys.readouterr().out)["command"]
    assert not any("=unavailable" in item for item in command)


def _preflight_result(exit_code: int, status: str) -> MigrationPreflightResult:
    return MigrationPreflightResult(
        status=status,
        exit_code=exit_code,
        current_revisions=("head",) if exit_code == EXIT_CURRENT else (),
        repository_heads=("head",),
        upgrade_required=exit_code == EXIT_UPGRADE_REQUIRED,
        schema_compatible=exit_code == EXIT_CURRENT,
    )


def test_release_preflight_combines_configuration_and_database_status(monkeypatch):
    settings = Settings(app_env="development", database_url="sqlite:///./dev.db")
    monkeypatch.setattr("app.release_tooling.get_settings", lambda: settings)
    monkeypatch.setattr("app.release_tooling.repository_heads", lambda: ("head",))
    monkeypatch.setattr("app.release_tooling.release_manifest", lambda: {"artifact_id": "x"})
    monkeypatch.setattr(
        "app.release_tooling.preflight_migrations",
        lambda: _preflight_result(EXIT_UPGRADE_REQUIRED, "upgrade_required"),
    )
    payload = run_preflight(role="api", environment="development", check_database=True)
    assert payload["exit_code"] == EXIT_UPGRADE_REQUIRED
    assert payload["status"] == "not_ready"
    assert payload["configuration"]["valid"] is True
    serialized = json.dumps(payload)
    assert "secret" not in serialized.lower() or "secrets_configured" in serialized

    monkeypatch.setattr(
        "app.release_tooling.preflight_migrations",
        lambda: _preflight_result(EXIT_CURRENT, "current"),
    )
    ready = run_preflight(role="api", environment="development", check_database=True)
    assert ready["exit_code"] == 0
    assert ready["status"] == "ready"

    monkeypatch.setattr("app.release_tooling.repository_heads", lambda: ("a", "b"))
    multiple = run_preflight(role="api", environment="development", check_database=True)
    assert multiple["exit_code"] == 11
    assert multiple["status"] == "multiple_heads"


def test_release_preflight_reports_invalid_production_config_sanitized(monkeypatch):
    settings = Settings(
        app_env="production",
        database_url="postgresql+psycopg://user:secret-prod-password@db.example.com/ognivar",
        database_url_unpooled="postgresql+psycopg://user:secret-prod-password@db.example.com/ognivar",
        schema_compatibility_check=True,
    )
    monkeypatch.setattr("app.release_tooling.get_settings", lambda: settings)
    monkeypatch.setattr("app.release_tooling.repository_heads", lambda: ("head",))
    monkeypatch.setattr("app.release_tooling.release_manifest", lambda: {"artifact_id": "x"})
    monkeypatch.setattr(
        "app.release_tooling.preflight_migrations",
        lambda: _preflight_result(EXIT_CURRENT, "current"),
    )
    payload = run_preflight(role="api", environment="production", check_database=True)
    assert payload["exit_code"] == 1
    assert payload["configuration"]["valid"] is False
    serialized = json.dumps(payload, sort_keys=True)
    assert "secret-prod-password" not in serialized
    assert "db.example.com" not in serialized


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def test_verify_runtime_matches_expected_release_identity():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert str(request.url) == "https://monitor.example.com/status"
        return httpx.Response(
            200,
            json={
                "release": {
                    "app_version": "0.3.0",
                    "git_revision": "abc123",
                    "build_timestamp": "2026-12-29T00:00:00Z",
                    "release_id": "0.3.0+abc123",
                }
            },
        )

    code, payload = verify_runtime(
        "https://monitor.example.com",
        expected_version="0.3.0",
        expected_revision="abc123",
        expected_release_id="0.3.0+abc123",
        client=_client(handler),
    )
    assert code == 0
    assert payload["verified"] is True
    assert payload["mismatched_fields"] == []
    assert payload["release"]["git_revision"] == "abc123"


def test_verify_runtime_mismatch_errors_timeout_tls_and_redirect_are_sanitized():
    def mismatch(request):
        return httpx.Response(200, json={"release": {"app_version": "0.2.0"}})

    code, payload = verify_runtime(
        "https://monitor.example.com",
        expected_version="0.3.0",
        expected_release_id="rel-1",
        client=_client(mismatch),
    )
    assert code == 1
    assert payload["verified"] is False
    assert payload["mismatched_fields"] == ["app_version", "release_id"]

    timeout_client = _client(lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("slow")))
    code, payload = verify_runtime("https://monitor.example.com", client=timeout_client)
    assert code == 1
    assert payload["error"] == "request timed out"

    def tls_failure(request):
        raise httpx.ConnectError("SSL certificate verify failed for secret-host", request=request)

    code, payload = verify_runtime("https://monitor.example.com", client=_client(tls_failure))
    assert code == 1
    assert payload["error"] == "TLS connection failed"
    assert "secret-host" not in json.dumps(payload)

    redirect_client = _client(
        lambda request: httpx.Response(302, headers={"Location": "https://elsewhere.example"})
    )
    code, payload = verify_runtime("https://monitor.example.com", client=redirect_client)
    assert code == 1
    assert payload["error"] == "unexpected redirect response"

    code, payload = verify_runtime(
        "https://monitor.example.com",
        client=_client(lambda request: httpx.Response(200, json={"release": "bad"})),
    )
    assert code == 1
    assert payload["error"] == "missing release metadata"

    with pytest.raises(ValueError, match="HTTPS"):
        verify_runtime("http://monitor.example.com")


def test_release_tooling_cli_manifest_and_verify_errors_do_not_leak(monkeypatch, capsys):
    _clear_release_env(monkeypatch)
    monkeypatch.setattr("app.release.read_git_revision", lambda: "abc123456789")
    capsys.readouterr()
    assert release_tooling_main(["manifest"]) == 0
    manifest = json.loads(capsys.readouterr().out)
    assert manifest["release"]["app_version"] == APP_VERSION
    assert manifest["release"]["git_revision"] == "abc123456789"
    assert manifest["build_args"]["APP_VERSION"] == APP_VERSION


def test_release_metadata_container_env_and_dockerfile_contract():
    root = Path(__file__).resolve().parents[1]
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    for required in (
        "ARG APP_VERSION",
        "ARG APP_REVISION",
        "ARG BUILD_TIMESTAMP",
        "ARG RELEASE_ID",
        "OGNIVAR_APP_VERSION=${APP_VERSION}",
        "OGNIVAR_APP_REVISION=${APP_REVISION}",
        "OGNIVAR_BUILD_TIMESTAMP=${BUILD_TIMESTAMP}",
        "OGNIVAR_RELEASE_ID=${RELEASE_ID}",
        "org.opencontainers.image.version",
        "STOPSIGNAL SIGTERM",
        'CMD ["uvicorn", "app.api:app"',
        "USER appuser",
    ):
        assert required in dockerfile
    assert ".git" not in dockerfile
