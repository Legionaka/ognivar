import hashlib
import json
import os
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from alembic import command
from app import backup
from app.auth import hash_token, issue_api_key
from app.backup import (
    BackupError,
    ToolInfo,
    ToolResult,
    create_backup,
    inspect_database,
    parse_postgres_endpoint,
    rehearse_backup,
    restore_backup,
    run_retention,
    run_smoke_validation,
    verify_backup,
)
from app.backup_config import BackupSettings
from app.backup_crypto import BackupKeyRing, generate_backup_encryption_key
from app.config import get_settings
from app.identity import password_hasher
from app.mfa_crypto import (
    MFAConfigurationError,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_secret,
)
from app.models import (
    APIKey,
    AuditEvent,
    GitHubDeployment,
    GitHubIntegration,
    Incident,
    IncidentDeployment,
    IncidentEscalation,
    IncidentEscalationPolicy,
    IncidentEscalationStep,
    IncidentEvent,
    MFACredential,
    MFALoginChallenge,
    MFARecoveryCode,
    NotificationDelivery,
    OnCallSchedule,
    OnCallScheduleMember,
    Organization,
    OrganizationMembership,
    Service,
    User,
    UserSession,
    WebhookEndpoint,
)
from app.recovery_validation import validate_mfa_recovery, validate_recovered_database

SYNTHETIC_MFA_KEY = "R" * 40
SYNTHETIC_MFA_WRONG_KEY = "W" * 40
SYNTHETIC_RATE_LIMIT_KEY = "synthetic-dr-rate-limit-hash-key-0123456789"
SYNTHETIC_LOGIN_PASSWORD = "synthetic-recovery-login-passphrase-only"
_PASSWORD_HASH: str | None = None


def _postgres_test_url() -> str:
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("OGNIVAR_TEST_POSTGRES_URL is not configured.")
    base_url = make_url(database_url)
    if base_url.host not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("PostgreSQL disaster recovery tests require a local disposable test database.")
    if not base_url.database or not base_url.database.endswith("_test"):
        pytest.fail("PostgreSQL disaster recovery tests require a database name ending in _test.")
    return database_url


def _quote_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


@pytest.fixture
def clear_settings_cache():
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def pg_admin(clear_settings_cache):
    database_url = _postgres_test_url()
    base_url = make_url(database_url)
    admin_engine = create_engine(database_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_engine.connect() as connection:
            database_name, server_version = connection.execute(
                text("SELECT current_database(), current_setting('server_version_num')::int")
            ).one()
            if database_name != base_url.database:
                pytest.fail(
                    "PostgreSQL disaster recovery tests connected to an unexpected database."
                )
            if server_version // 10000 != 17:
                pytest.skip("PostgreSQL disaster recovery tests require PostgreSQL 17.")
        yield base_url, admin_engine
    finally:
        admin_engine.dispose()


@contextmanager
def _disposable_database(admin_engine, base_url, tag: str):
    name = f"ognivar_dr_{tag}_{uuid.uuid4().hex[:12]}_test"
    with admin_engine.connect() as connection:
        connection.execute(text(f"CREATE DATABASE {_quote_identifier(name)} TEMPLATE template0"))
    database_url = base_url.set(database=name).render_as_string(hide_password=False)
    try:
        yield name, database_url
    finally:
        with admin_engine.connect() as connection:
            connection.execute(
                text(f"DROP DATABASE IF EXISTS {_quote_identifier(name)} WITH (FORCE)")
            )


def _set_database_env(monkeypatch, database_url: str) -> None:
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", database_url)
    get_settings.cache_clear()


def _migrate(monkeypatch, database_url: str) -> None:
    _set_database_env(monkeypatch, database_url)
    repository_root = Path(__file__).resolve().parents[1]
    alembic_config = Config(str(repository_root / "alembic.ini"))
    alembic_config.set_main_option("script_location", str(repository_root / "alembic"))
    command.upgrade(alembic_config, "head")


def _password_hash() -> str:
    global _PASSWORD_HASH
    if _PASSWORD_HASH is None:
        _PASSWORD_HASH = password_hasher.hash(SYNTHETIC_LOGIN_PASSWORD)
    return _PASSWORD_HASH


def _configure_synthetic_settings(monkeypatch) -> None:
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", SYNTHETIC_MFA_KEY)
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    monkeypatch.setenv("OGNIVAR_RATE_LIMIT_HASH_KEY", SYNTHETIC_RATE_LIMIT_KEY)
    get_settings.cache_clear()


def _seed_synthetic_data(session_factory) -> dict:
    now = datetime.now(UTC)
    suffix = uuid.uuid4().hex[:8]
    org_a_id = str(uuid.uuid4())
    org_b_id = str(uuid.uuid4())
    user_a_id = str(uuid.uuid4())
    user_b_id = str(uuid.uuid4())
    user_c_id = str(uuid.uuid4())
    service_a1_id = str(uuid.uuid4())
    service_a2_id = str(uuid.uuid4())
    service_b1_id = str(uuid.uuid4())
    incident_id = str(uuid.uuid4())
    endpoint_id = str(uuid.uuid4())
    integration_id = str(uuid.uuid4())
    deployment_id = str(uuid.uuid4())
    schedule_id = str(uuid.uuid4())
    policy_id = str(uuid.uuid4())
    credential_a_id = str(uuid.uuid4())
    credential_b_id = str(uuid.uuid4())

    session_token = f"ogns_synthetic_{uuid.uuid4().hex}"
    api_key_plaintext, api_key = issue_api_key(
        org_a_id, "synthetic recovery smoke key", ["monitor:read"]
    )
    totp_secret_a = generate_totp_secret()
    totp_secret_b = generate_totp_secret()
    ciphertext_a = encrypt_totp_secret(totp_secret_a, user_id=user_a_id)
    ciphertext_b = encrypt_totp_secret(totp_secret_b, user_id=user_b_id)
    _display_codes, recovery_hashes = generate_recovery_codes(count=3)
    challenge_token = f"ogmc_synthetic_{uuid.uuid4().hex}"
    challenge_hash = hash_token(challenge_token)
    session_hash = hash_token(session_token)

    api_key_hash = api_key.key_hash
    with session_factory() as session:
        session.add_all(
            [
                Organization(
                    id=org_a_id,
                    name=f"Synthetic Recovery Org A {suffix}",
                    slug=f"recovery-a-{suffix}",
                ),
                Organization(
                    id=org_b_id,
                    name=f"Synthetic Recovery Org B {suffix}",
                    slug=f"recovery-b-{suffix}",
                ),
                User(
                    id=user_a_id,
                    email=f"recovery-owner-a-{suffix}@example.test",
                    display_name="Synthetic Recovery Owner A",
                    password_hash=_password_hash(),
                ),
                User(
                    id=user_b_id,
                    email=f"recovery-pending-b-{suffix}@example.test",
                    display_name="Synthetic Recovery Pending B",
                    password_hash=_password_hash(),
                ),
                User(
                    id=user_c_id,
                    email=f"recovery-owner-c-{suffix}@example.test",
                    display_name="Synthetic Recovery Owner C",
                    password_hash=_password_hash(),
                ),
            ]
        )
        session.flush()
        session.add_all(
            [
                OrganizationMembership(organization_id=org_a_id, user_id=user_a_id, role="owner"),
                OrganizationMembership(organization_id=org_a_id, user_id=user_b_id, role="member"),
                OrganizationMembership(organization_id=org_b_id, user_id=user_c_id, role="owner"),
                UserSession(
                    user_id=user_a_id,
                    organization_id=org_a_id,
                    token_hash=session_hash,
                    expires_at=now + timedelta(hours=4),
                ),
                Service(
                    id=service_a1_id,
                    organization_id=org_a_id,
                    name="Synthetic API A1",
                    url="https://synthetic-a1.example.test/health",
                    created_at=now - timedelta(seconds=30),
                ),
                Service(
                    id=service_a2_id,
                    organization_id=org_a_id,
                    name="Synthetic Worker A2",
                    url="https://synthetic-a2.example.test/health",
                    created_at=now - timedelta(seconds=20),
                ),
                Service(
                    id=service_b1_id,
                    organization_id=org_b_id,
                    name="Synthetic Service B1",
                    url="https://synthetic-b1.example.test/health",
                    created_at=now - timedelta(seconds=10),
                ),
                WebhookEndpoint(
                    id=endpoint_id,
                    organization_id=org_a_id,
                    name="Synthetic Recovery Webhook",
                    url="https://webhook.example.test/synthetic-recovery",
                    event_types=["incident.opened"],
                    enabled=True,
                ),
                OnCallSchedule(
                    id=schedule_id,
                    organization_id=org_a_id,
                    name="Synthetic Primary Rotation",
                    rotation_starts_at=now - timedelta(hours=1),
                    enabled=True,
                ),
                AuditEvent(
                    organization_id=org_a_id,
                    action="synthetic.recovery.seeded",
                    target_type="synthetic_seed",
                    details={"synthetic": True},
                ),
                MFACredential(
                    id=credential_a_id,
                    user_id=user_a_id,
                    secret_ciphertext=ciphertext_a,
                    confirmed_at=now - timedelta(days=2),
                    last_used_totp_counter=424242,
                ),
                MFACredential(
                    id=credential_b_id,
                    user_id=user_b_id,
                    secret_ciphertext=ciphertext_b,
                    confirmed_at=None,
                    last_used_totp_counter=None,
                ),
                api_key,
            ]
        )
        session.flush()
        session.add_all(
            [
                Incident(
                    id=incident_id,
                    organization_id=org_a_id,
                    service_id=service_a1_id,
                    status="open",
                    failure_count=3,
                    started_at=now - timedelta(minutes=5),
                    last_failure_at=now - timedelta(minutes=1),
                ),
                GitHubIntegration(
                    id=integration_id,
                    organization_id=org_a_id,
                    service_id=service_a1_id,
                    repository="synthetic-org/synthetic-service",
                    enabled=True,
                ),
                IncidentEscalationPolicy(
                    id=policy_id,
                    organization_id=org_a_id,
                    service_id=service_a1_id,
                    name="Synthetic Escalation Policy",
                    enabled=True,
                ),
            ]
        )
        session.flush()
        session.add_all(
            [
                IncidentEvent(
                    organization_id=org_a_id,
                    incident_id=incident_id,
                    event_type="opened",
                    message="Synthetic recovered incident opened",
                    details={"synthetic": True},
                ),
                NotificationDelivery(
                    organization_id=org_a_id,
                    endpoint_id=endpoint_id,
                    incident_id=incident_id,
                    event_type="incident.opened",
                    idempotency_key=f"synthetic-incident-opened-{incident_id}",
                    payload={"incident_id": incident_id, "synthetic": True},
                    status="queued",
                    attempt_count=0,
                    available_at=now,
                ),
                GitHubDeployment(
                    id=deployment_id,
                    organization_id=org_a_id,
                    service_id=service_a1_id,
                    integration_id=integration_id,
                    github_deployment_id=f"synthetic-deployment-{suffix}",
                    repository="synthetic-org/synthetic-service",
                    state="success",
                    created_at=now - timedelta(minutes=10),
                ),
                OnCallScheduleMember(
                    organization_id=org_a_id,
                    schedule_id=schedule_id,
                    user_id=user_a_id,
                    position=0,
                ),
                IncidentEscalationStep(
                    organization_id=org_a_id,
                    policy_id=policy_id,
                    schedule_id=schedule_id,
                    step_number=1,
                    delay_seconds=60,
                ),
                IncidentEscalation(
                    organization_id=org_a_id,
                    incident_id=incident_id,
                    policy_id=policy_id,
                    status="active",
                    current_step_number=1,
                    next_escalation_at=now + timedelta(hours=1),
                ),
                MFALoginChallenge(
                    user_id=user_a_id,
                    organization_id=org_a_id,
                    token_hash=challenge_hash,
                    expires_at=now + timedelta(minutes=5),
                    attempt_count=0,
                ),
            ]
        )
        session.flush()
        session.add_all(
            [
                IncidentDeployment(
                    organization_id=org_a_id,
                    incident_id=incident_id,
                    deployment_id=deployment_id,
                    correlation_type="preceding",
                    correlated_at=now - timedelta(minutes=4),
                ),
            ]
            + [
                MFARecoveryCode(
                    credential_id=credential_a_id,
                    code_hash=code_hash,
                    consumed_at=now - timedelta(hours=1) if index == 0 else None,
                )
                for index, code_hash in enumerate(recovery_hashes)
            ]
        )
        session.commit()

    return {
        "org_a_id": org_a_id,
        "org_b_id": org_b_id,
        "user_a_id": user_a_id,
        "user_b_id": user_b_id,
        "service_a_ids": {service_a1_id, service_a2_id},
        "service_b_id": service_b1_id,
        "incident_id": incident_id,
        "api_key_plaintext": api_key_plaintext,
        "session_token": session_token,
        "session_hash": session_hash,
        "api_key_hash": api_key_hash,
        "ciphertext_a": ciphertext_a,
        "ciphertext_b": ciphertext_b,
        "recovery_hashes": recovery_hashes,
        "challenge_hash": challenge_hash,
        "expected_counts": {
            "organizations": 3,
            "users": 3,
            "organization_memberships": 3,
            "user_sessions": 1,
            "api_keys": 1,
            "services": 3,
            "incidents": 1,
            "open_incidents": 1,
            "incident_events": 1,
            "incident_deployments": 1,
            "webhook_endpoints": 1,
            "notification_deliveries": 1,
            "github_integrations": 1,
            "github_deployments": 1,
            "mfa_credentials": 2,
            "mfa_recovery_codes": 3,
            "mfa_login_challenges": 1,
            "audit_events": 1,
            "queued_notification_deliveries": 1,
            "confirmed_mfa_credentials": 1,
        },
    }


def test_postgres17_backup_verify_restore_roundtrip_with_synthetic_mfa_and_smoke(
    pg_admin, tmp_path, monkeypatch, capsys
):
    base_url, admin_engine = pg_admin
    with (
        _disposable_database(admin_engine, base_url, "src") as (_source_name, source_url),
        _disposable_database(admin_engine, base_url, "dst") as (_target_name, target_url),
    ):
        _configure_synthetic_settings(monkeypatch)
        _migrate(monkeypatch, source_url)
        source_engine = create_engine(source_url)
        source_factory = sessionmaker(bind=source_engine, autoflush=False, expire_on_commit=False)
        try:
            seeded = _seed_synthetic_data(source_factory)
            source_engine.dispose()

            backup_dir = tmp_path / "backups"
            created = create_backup(
                source_env="DATABASE_URL_UNPOOLED",
                output_dir=backup_dir,
                timeout_seconds=120,
            )
            assert created["status"] == "created"
            artifact = backup_dir / created["artifact_name"]
            manifest = backup_dir / created["manifest_name"]
            assert artifact.is_file()
            assert manifest.is_file()

            manifest_raw = manifest.read_text(encoding="utf-8")
            manifest_data = json.loads(manifest_raw)
            assert manifest_data["manifest_format_version"] == 1
            assert manifest_data["archive_format"] == "pg_dump_custom"
            assert manifest_data["postgresql_server_major"] == 17
            assert manifest_data["verification_status"] == "verified"
            assert "synthetic_" not in manifest_raw
            assert "password" not in manifest_raw.lower()
            assert "postgresql://" not in manifest_raw
            assert "postgresql+psycopg://" not in manifest_raw

            verified = verify_backup(artifact, timeout_seconds=60)
            assert verified["valid"] is True
            assert all(verified["checks"].values())
            assert verified["integrity_only"] is True
            assert verified["restore_rehearsed"] is False
            assert verified["checks"]["archive_readable"] is True

            monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", target_url)
            monkeypatch.setenv("OGNIVAR_SMOKE_API_KEY", seeded["api_key_plaintext"])
            monkeypatch.setenv("OGNIVAR_SMOKE_SESSION_TOKEN", seeded["session_token"])
            restored = restore_backup(
                artifact_path=artifact,
                target_env="OGNIVAR_RESTORE_DATABASE_URL",
                mode="isolated-rehearsal",
                confirm_isolated_target=True,
                timeout_seconds=120,
                smoke_api_key_env="OGNIVAR_SMOKE_API_KEY",
                smoke_session_token_env="OGNIVAR_SMOKE_SESSION_TOKEN",
            )
            assert restored["status"] == "restored"
            assert restored["restore_duration_seconds"] > 0
            assert restored["total_elapsed_seconds"] >= restored["restore_duration_seconds"]
            assert restored["schema_compatibility"]["migrations_applied"] is False
            assert restored["production_recovery_verified"] is False
            print(f"MEASURED_RESTORE_DURATION_SECONDS={restored['restore_duration_seconds']}")

            validation = restored["validation"]
            assert validation["valid"] is True
            database_report = validation["database"]
            assert database_report["valid"] is True
            assert database_report["revision_matches"] is True
            assert database_report["missing_tables"] == []
            assert database_report["missing_indexes"] == []
            assert database_report["foreign_key_orphan_count"] == 0
            assert database_report["invariant_failures"] == {}
            assert database_report["counts"] == seeded["expected_counts"]

            mfa_report = validation["mfa"]
            assert mfa_report["valid"] is True
            assert mfa_report["credential_total"] == 2
            assert mfa_report["credential_confirmed"] == 1
            assert mfa_report["credential_pending"] == 1
            assert mfa_report["decryptable_credentials"] == 2
            assert mfa_report["missing_key_credentials"] == 0
            assert mfa_report["undecryptable_credentials"] == 0
            assert mfa_report["replay_state_credentials"] == 1
            assert mfa_report["recovery_codes_total"] == 3
            assert mfa_report["recovery_codes_consumed"] == 1
            assert mfa_report["invalid_recovery_code_hashes"] == 0
            assert mfa_report["challenges_total"] == 1
            assert mfa_report["invalid_challenge_hashes"] == 0

            worker_report = validation["worker"]
            assert worker_report["valid"] is True
            assert worker_report["external_calls_performed"] is False
            assert worker_report["processed_check_jobs"] == 0
            assert worker_report["processed_notifications"] == 0
            assert worker_report["processed_email_notifications"] == 0
            assert worker_report["processed_escalations"] == 0
            assert worker_report["evaluated_slo_alert_policies"] == 0

            api_report = validation["api"]
            assert api_report["valid"] is True
            assert api_report["health_status"] == 200
            assert api_report["ready_status"] == 200
            assert api_report["unauthenticated_services_status"] == 401
            assert api_report["unauthenticated_mfa_status"] == 401
            assert api_report["api_key_authenticated_services_status"] == 200
            assert api_report["api_key_tenant_isolation_ok"] is True
            assert api_report["api_key_mfa_endpoint_denied"] is True
            assert api_report["session_authenticated_services_status"] == 200
            assert api_report["session_tenant_isolation_ok"] is True
            assert api_report["session_mfa_status"] == 200
            assert api_report["session_mfa_enabled"] is True

            target_engine = create_engine(target_url)
            target_factory = sessionmaker(
                bind=target_engine, autoflush=False, expire_on_commit=False
            )
            try:
                with target_factory() as session:
                    restored_services = (
                        session.execute(
                            select(Service.id).where(Service.organization_id == seeded["org_a_id"])
                        )
                        .scalars()
                        .all()
                    )
                    assert set(restored_services) == seeded["service_a_ids"]
                    organization_b_services = session.execute(
                        select(func.count())
                        .select_from(Service)
                        .where(Service.organization_id == seeded["org_b_id"])
                    ).scalar_one()
                    assert organization_b_services == 1
                    session_row = session.execute(
                        select(UserSession.token_hash).where(
                            UserSession.token_hash == seeded["session_hash"]
                        )
                    ).scalar_one()
                    assert session_row == seeded["session_hash"]
                    api_key_row = session.execute(
                        select(APIKey.key_hash).where(APIKey.key_hash == seeded["api_key_hash"])
                    ).scalar_one()
                    assert api_key_row == seeded["api_key_hash"]
                    ciphertext_a = session.execute(
                        select(MFACredential.secret_ciphertext).where(
                            MFACredential.user_id == seeded["user_a_id"]
                        )
                    ).scalar_one()
                    assert ciphertext_a == seeded["ciphertext_a"]
                    assert (
                        session.execute(
                            select(MFACredential.secret_ciphertext).where(
                                MFACredential.user_id == seeded["user_b_id"]
                            )
                        ).scalar_one()
                        == seeded["ciphertext_b"]
                    )
                    pending_confirmed_at = session.execute(
                        select(MFACredential.confirmed_at).where(
                            MFACredential.user_id == seeded["user_b_id"]
                        )
                    ).scalar_one()
                    assert pending_confirmed_at is None
                    counter = session.execute(
                        select(MFACredential.last_used_totp_counter).where(
                            MFACredential.user_id == seeded["user_a_id"]
                        )
                    ).scalar_one()
                    assert counter == 424242
                    restored_recovery_hashes = set(
                        session.execute(select(MFARecoveryCode.code_hash)).scalars().all()
                    )
                    assert restored_recovery_hashes == set(seeded["recovery_hashes"])
                    challenge_hash = session.execute(
                        select(MFALoginChallenge.token_hash)
                    ).scalar_one()
                    assert challenge_hash == seeded["challenge_hash"]
                    assert not challenge_hash.startswith("ogmc_")
                    incident_status = session.execute(
                        select(Incident.status).where(Incident.id == seeded["incident_id"])
                    ).scalar_one()
                    assert incident_status == "open"
                    delivery_status = session.execute(
                        select(NotificationDelivery.status)
                    ).scalar_one()
                    assert delivery_status == "queued"
                    deployment_state = session.execute(select(GitHubDeployment.state)).scalar_one()
                    assert deployment_state == "success"
                    audit_count = session.execute(
                        select(func.count()).select_from(AuditEvent)
                    ).scalar_one()
                    assert audit_count == 1
            finally:
                target_engine.dispose()

            monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", SYNTHETIC_MFA_WRONG_KEY)
            get_settings.cache_clear()
            wrong_key_report = validate_mfa_recovery(target_factory)
            assert wrong_key_report["valid"] is False
            assert wrong_key_report["missing_key_credentials"] == 2
            assert wrong_key_report["undecryptable_credentials"] == 0
            assert wrong_key_report["decryptable_credentials"] == 0
            with pytest.raises(MFAConfigurationError):
                decrypt_totp_secret(seeded["ciphertext_a"], user_id=seeded["user_a_id"])

            monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY", raising=False)
            monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
            get_settings.cache_clear()
            missing_key_report = validate_mfa_recovery(target_factory)
            assert missing_key_report["valid"] is False
            assert missing_key_report["missing_key_credentials"] == 2
            with pytest.raises(MFAConfigurationError):
                decrypt_totp_secret(seeded["ciphertext_a"], user_id=seeded["user_a_id"])

            monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", SYNTHETIC_MFA_KEY)
            get_settings.cache_clear()
            matching_report = validate_mfa_recovery(target_factory)
            assert matching_report["valid"] is True
            assert matching_report["decryptable_credentials"] == 2

            captured = capsys.readouterr()
            assert seeded["api_key_plaintext"] not in captured.out + captured.err
            assert seeded["session_token"] not in captured.out + captured.err
            assert seeded["ciphertext_a"] not in captured.out + captured.err
        finally:
            source_engine.dispose()


def test_postgres17_verification_corruption_and_cli_clean_output(
    pg_admin, tmp_path, monkeypatch, capsys
):
    base_url, admin_engine = pg_admin
    with _disposable_database(admin_engine, base_url, "ver") as (_name, source_url):
        _configure_synthetic_settings(monkeypatch)
        _migrate(monkeypatch, source_url)
        backup_dir = tmp_path / "backups"
        created = create_backup(
            source_env="DATABASE_URL_UNPOOLED", output_dir=backup_dir, timeout_seconds=120
        )
        artifact = backup_dir / created["artifact_name"]
        manifest = backup_dir / created["manifest_name"]
        verified = verify_backup(artifact, timeout_seconds=60)
        assert verified["valid"] is True

        capsys.readouterr()
        exit_code = backup.main(["verify", "--artifact", str(artifact)])
        captured = capsys.readouterr()
        assert exit_code == 0
        payload = json.loads(captured.out)
        assert payload["valid"] is True
        assert captured.err == ""

        corrupted_dir = tmp_path / "corrupted"
        corrupted_dir.mkdir()
        missing_artifact_dir = tmp_path / "missing_artifact"
        missing_artifact_dir.mkdir()
        for item in backup_dir.iterdir():
            (missing_artifact_dir / item.name).parent.mkdir(parents=True, exist_ok=True)
        missing_manifest_artifact = missing_artifact_dir / artifact.name
        missing_manifest_artifact.write_bytes(artifact.read_bytes())
        missing_manifest = verify_backup(missing_manifest_artifact, timeout_seconds=60)
        assert missing_manifest["valid"] is False
        assert any(error["code"] == "manifest_missing" for error in missing_manifest["errors"])

        corrupt_manifest_artifact = corrupted_dir / artifact.name
        corrupt_manifest_artifact.write_bytes(artifact.read_bytes())
        corrupt_manifest_manifest = corrupted_dir / manifest.name
        corrupt_manifest_manifest.write_bytes(b"{corrupt-manifest")
        corrupt_manifest = verify_backup(corrupt_manifest_artifact, timeout_seconds=60)
        assert corrupt_manifest["valid"] is False
        assert any(error["code"] == "invalid_manifest_json" for error in corrupt_manifest["errors"])

        tampered_dir = tmp_path / "tampered"
        tampered_dir.mkdir()
        tampered_artifact = tampered_dir / artifact.name
        original_bytes = artifact.read_bytes()
        tampered_artifact.write_bytes(original_bytes[: len(original_bytes) // 2])
        tampered_manifest_path = tampered_dir / manifest.name
        tampered_manifest_path.write_bytes(manifest.read_bytes())
        tampered = verify_backup(tampered_artifact, timeout_seconds=60)
        assert tampered["valid"] is False
        assert tampered["checks"]["artifact_size_matches"] is False
        assert tampered["checks"]["sha256_matches"] is False
        assert tampered["checks"]["archive_readable"] is False

        wrong_checksum_dir = tmp_path / "wrong_checksum"
        wrong_checksum_dir.mkdir()
        wrong_checksum_artifact = wrong_checksum_dir / artifact.name
        wrong_checksum_artifact.write_bytes(original_bytes)
        manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
        manifest_data["artifact_sha256"] = "0" * 64
        (wrong_checksum_dir / manifest.name).write_text(
            json.dumps(manifest_data, sort_keys=True, separators=(",", ":")),
            encoding="utf-8",
        )
        wrong_checksum = verify_backup(wrong_checksum_artifact, timeout_seconds=60)
        assert wrong_checksum["valid"] is False
        assert wrong_checksum["checks"]["sha256_matches"] is False
        assert wrong_checksum["checks"]["artifact_size_matches"] is True
        assert any(error["code"] == "checksum_mismatch" for error in wrong_checksum["errors"])

        wrong_size_dir = tmp_path / "wrong_size"
        wrong_size_dir.mkdir()
        wrong_size_artifact = wrong_size_dir / artifact.name
        wrong_size_artifact.write_bytes(original_bytes)
        manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
        manifest_data["artifact_byte_size"] = len(original_bytes) + 1
        (wrong_size_dir / manifest.name).write_text(
            json.dumps(manifest_data, sort_keys=True, separators=(",", ":")),
            encoding="utf-8",
        )
        wrong_size = verify_backup(wrong_size_artifact, timeout_seconds=60)
        assert wrong_size["valid"] is False
        assert wrong_size["checks"]["artifact_size_matches"] is False

        unsupported_dir = tmp_path / "unsupported"
        unsupported_dir.mkdir()
        unsupported_artifact = unsupported_dir / artifact.name
        unsupported_artifact.write_bytes(original_bytes)
        manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
        manifest_data["manifest_format_version"] = 99
        (unsupported_dir / manifest.name).write_text(
            json.dumps(manifest_data, sort_keys=True, separators=(",", ":")),
            encoding="utf-8",
        )
        unsupported = verify_backup(unsupported_artifact, timeout_seconds=60)
        assert unsupported["valid"] is False
        assert any(
            error["code"] == "unsupported_manifest_version" for error in unsupported["errors"]
        )

        invalid_archive_content = b"not a PostgreSQL custom archive"
        invalid_dir = tmp_path / "invalid_archive"
        invalid_dir.mkdir()
        invalid_artifact = invalid_dir / artifact.name
        invalid_artifact.write_bytes(invalid_archive_content)
        manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
        manifest_data["artifact_byte_size"] = len(invalid_archive_content)
        manifest_data["artifact_sha256"] = hashlib.sha256(invalid_archive_content).hexdigest()
        (invalid_dir / manifest.name).write_text(
            json.dumps(manifest_data, sort_keys=True, separators=(",", ":")),
            encoding="utf-8",
        )
        invalid_archive = verify_backup(invalid_artifact, timeout_seconds=60)
        assert invalid_archive["valid"] is False
        assert invalid_archive["checks"]["sha256_matches"] is True
        assert invalid_archive["checks"]["artifact_size_matches"] is True
        assert invalid_archive["checks"]["archive_readable"] is False
        assert any(error["code"] == "archive_unreadable" for error in invalid_archive["errors"])

        capsys.readouterr()
        invalid_exit = backup.main(["verify", "--artifact", str(wrong_checksum_artifact)])
        captured = capsys.readouterr()
        assert invalid_exit == backup.EXIT_VERIFY_FAILED
        payload = json.loads(captured.out)
        assert payload["valid"] is False
        assert captured.err == ""
        assert artifact.read_bytes() == original_bytes
        assert "://" not in captured.out
        assert "synthetic_backup_password" not in captured.out
        assert "postgresql+psycopg" not in captured.out


def test_postgres17_backup_failure_paths_are_sanitized_and_clean_up(
    pg_admin, tmp_path, monkeypatch
):
    base_url, admin_engine = pg_admin
    with _disposable_database(admin_engine, base_url, "fail") as (_name, source_url):
        _configure_synthetic_settings(monkeypatch)
        _migrate(monkeypatch, source_url)
        output_dir = tmp_path / "backups"

        monkeypatch.delenv("OGNIVAR_TEST_POSTGRES_URL", raising=False)
        monkeypatch.delenv("DATABASE_URL_UNPOOLED", raising=False)
        with pytest.raises(BackupError) as exc_info:
            create_backup(source_env="DATABASE_URL_UNPOOLED", output_dir=output_dir)
        assert exc_info.value.code == "missing_source_configuration"
        assert not output_dir.exists()

        for _, bad_url, expected_code in (
            (
                "invalid scheme",
                "sqlite:///synthetic-invalid.sqlite",
                "unsupported_database_url",
            ),
            (
                "invalid tls",
                source_url + ("&" if "?" in source_url else "?") + "sslmode=disable",
                "insecure_tls_disabled",
            ),
            (
                "malformed",
                "postgresql+psycopg://ognivar:synthetic-secret-pw@:notaport/ognivar_test",
                "invalid_database_configuration",
            ),
        ):
            monkeypatch.setenv("DATABASE_URL_UNPOOLED", bad_url)
            get_settings.cache_clear()
            with pytest.raises(BackupError) as exc_info:
                create_backup(source_env="DATABASE_URL_UNPOOLED", output_dir=output_dir)
            assert exc_info.value.code == expected_code
            assert "synthetic-secret-pw" not in json.dumps(exc_info.value.to_dict())
            assert not output_dir.exists()

        unreachable_url = base_url.set(
            username="ognivar",
            password="synthetic_unreachable_password",
            host="127.0.0.1",
            port=1,
            database="ognivar_unreachable_test",
        ).render_as_string(hide_password=False)
        monkeypatch.setenv("DATABASE_URL_UNPOOLED", unreachable_url)
        get_settings.cache_clear()
        with pytest.raises(BackupError) as exc_info:
            create_backup(source_env="DATABASE_URL_UNPOOLED", output_dir=output_dir)
        assert exc_info.value.code == "database_connection_failed"
        assert exc_info.value.exit_code == backup.EXIT_ERROR
        serialized = json.dumps(exc_info.value.to_dict())
        assert "synthetic_unreachable_password" not in serialized
        assert "postgresql" not in serialized
        assert not output_dir.exists()

        output_file = tmp_path / "not-a-directory"
        output_file.write_text("synthetic placeholder", encoding="utf-8")
        monkeypatch.setenv("DATABASE_URL_UNPOOLED", source_url)
        get_settings.cache_clear()
        with pytest.raises(BackupError) as exc_info:
            create_backup(source_env="DATABASE_URL_UNPOOLED", output_dir=output_file)
        assert exc_info.value.code == "backup_directory_unavailable"

        real_resolve = backup._resolve_pg_tool

        def missing_pg_dump(name, override=None, timeout_seconds=10.0):
            if name == "pg_dump":
                raise BackupError("pg_tool_missing", "PostgreSQL tool pg_dump was not found")
            return real_resolve(name, override=override, timeout_seconds=timeout_seconds)

        monkeypatch.setattr(backup, "_resolve_pg_tool", missing_pg_dump)
        with pytest.raises(BackupError) as exc_info:
            create_backup(source_env="DATABASE_URL_UNPOOLED", output_dir=output_dir)
        assert exc_info.value.code == "pg_tool_missing"
        assert not output_dir.exists()

        def incompatible_pg_dump(name, override=None, timeout_seconds=10.0):
            if name == "pg_dump":
                return ToolInfo(path="/synthetic/old/pg_dump", name=name, version="16.4", major=16)
            return real_resolve(name, override=override, timeout_seconds=timeout_seconds)

        monkeypatch.setattr(backup, "_resolve_pg_tool", incompatible_pg_dump)
        with pytest.raises(BackupError) as exc_info:
            create_backup(source_env="DATABASE_URL_UNPOOLED", output_dir=output_dir)
        assert exc_info.value.code == "incompatible_pg_dump_version"
        assert not output_dir.exists()

        monkeypatch.setattr(backup, "_resolve_pg_tool", real_resolve)
        real_run_tool = backup._run_tool
        captured_args: list[str] = []

        def timeout_pg_dump(args, *, env, timeout_seconds, tool_name, capture_stdout=False):
            captured_args.extend(args)
            if tool_name == "pg_dump" and any(item.startswith("--file=") for item in args):
                file_arg = next(item for item in args if item.startswith("--file="))
                Path(file_arg.split("=", 1)[1]).write_bytes(b"truncated synthetic archive")
                return ToolResult(returncode=None, timed_out=True, stdout_size=0, stderr_size=0)
            return real_run_tool(
                args,
                env=env,
                timeout_seconds=timeout_seconds,
                tool_name=tool_name,
                capture_stdout=capture_stdout,
            )

        monkeypatch.setattr(backup, "_run_tool", timeout_pg_dump)
        with pytest.raises(BackupError) as exc_info:
            create_backup(
                source_env="DATABASE_URL_UNPOOLED",
                output_dir=output_dir,
                timeout_seconds=1,
            )
        assert exc_info.value.code == "pg_dump_timeout"
        assert list(output_dir.iterdir()) == []

        def interrupted_pg_dump(args, *, env, timeout_seconds, tool_name, capture_stdout=False):
            if tool_name == "pg_dump" and any(item.startswith("--file=") for item in args):
                file_arg = next(item for item in args if item.startswith("--file="))
                Path(file_arg.split("=", 1)[1]).write_bytes(b"interrupted synthetic archive")
                raise KeyboardInterrupt
            return real_run_tool(
                args,
                env=env,
                timeout_seconds=timeout_seconds,
                tool_name=tool_name,
                capture_stdout=capture_stdout,
            )

        monkeypatch.setattr(backup, "_run_tool", interrupted_pg_dump)
        with pytest.raises(KeyboardInterrupt):
            create_backup(source_env="DATABASE_URL_UNPOOLED", output_dir=output_dir)
        assert list(output_dir.iterdir()) == []

        monkeypatch.setattr(backup, "_run_tool", real_run_tool)
        created_output = create_backup(
            source_env="DATABASE_URL_UNPOOLED", output_dir=output_dir, timeout_seconds=120
        )
        assert (output_dir / created_output["artifact_name"]).is_file()
        assert not list(output_dir.glob("*.partial"))


def test_postgres17_restore_safety_guards_and_identity_checks(pg_admin, tmp_path, monkeypatch):
    base_url, admin_engine = pg_admin
    with (
        _disposable_database(admin_engine, base_url, "grd") as (_source_name, source_url),
        _disposable_database(admin_engine, base_url, "grt") as (_target_name, target_url),
    ):
        _configure_synthetic_settings(monkeypatch)
        _migrate(monkeypatch, source_url)
        backup_dir = tmp_path / "backups"
        created = create_backup(
            source_env="DATABASE_URL_UNPOOLED", output_dir=backup_dir, timeout_seconds=120
        )
        artifact = backup_dir / created["artifact_name"]
        target_endpoint = parse_postgres_endpoint(target_url)
        source_endpoint = parse_postgres_endpoint(source_url)

        source_engine = create_engine(source_url)
        source_factory = sessionmaker(bind=source_engine)
        seeded = _seed_synthetic_data(source_factory)
        source_engine.dispose()

        def assert_guard_error(**kwargs):
            defaults = {
                "artifact_path": artifact,
                "target_env": "OGNIVAR_RESTORE_DATABASE_URL",
                "mode": "isolated-rehearsal",
                "confirm_isolated_target": True,
                "allow_nonlocal_isolated": False,
                "allow_neon_isolated_branch": False,
                "timeout_seconds": 120,
            }
            defaults.update(kwargs)
            with pytest.raises(BackupError) as exc_info:
                restore_backup(**defaults)
            assert exc_info.value.exit_code == backup.EXIT_UNSAFE_TARGET
            return exc_info.value

        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", target_url)
        assert assert_guard_error(mode=None).code == "restore_mode_required"
        assert (
            assert_guard_error(confirm_isolated_target=False).code
            == "isolated_target_confirmation_required"
        )
        monkeypatch.delenv("OGNIVAR_RESTORE_DATABASE_URL", raising=False)
        assert assert_guard_error().code == "missing_target_configuration"

        monkeypatch.setenv("DATABASE_URL", target_url)
        get_settings.cache_clear()
        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", target_url)
        assert assert_guard_error().code == "configured_application_database_rejected"
        _set_database_env(monkeypatch, source_url)

        alias_url = target_url
        monkeypatch.setenv("PROD_DATABASE_URL", alias_url)
        assert (
            assert_guard_error(target_env="DATABASE_URL").code
            == "production_configuration_alias_rejected"
        )
        assert (
            assert_guard_error(target_env="PROD_DATABASE_URL").code
            == "production_configuration_alias_rejected"
        )
        monkeypatch.delenv("PROD_DATABASE_URL", raising=False)

        neon_pooler_app_url = base_url.set(
            host="ep-synthetic-pooler.us-east-2.aws.neon.tech",
            database="neondb",
            query={"sslmode": "verify-full"},
        ).render_as_string(hide_password=False)
        neon_direct_target_url = base_url.set(
            host="ep-synthetic.us-east-2.aws.neon.tech",
            database="neondb",
            query={"sslmode": "verify-full"},
        ).render_as_string(hide_password=False)
        _set_database_env(monkeypatch, neon_pooler_app_url)
        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", neon_direct_target_url)
        assert (
            assert_guard_error(
                allow_nonlocal_isolated=True,
                allow_neon_isolated_branch=True,
            ).code
            == "configured_application_database_rejected"
        )

        monkeypatch.delenv("DATABASE_URL", raising=False)
        monkeypatch.delenv("DATABASE_URL_UNPOOLED", raising=False)
        monkeypatch.setenv("DATABASE_URL", base_url.render_as_string(hide_password=False))
        monkeypatch.setenv("DATABASE_URL_UNPOOLED", base_url.render_as_string(hide_password=False))
        get_settings.cache_clear()

        nonlocal_url = base_url.set(
            host="db.example.invalid", database="ognivar_restore_test"
        ).render_as_string(hide_password=False)
        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", nonlocal_url)
        assert assert_guard_error().code == "nonlocal_target_acknowledgement_required"

        neon_direct_url = base_url.set(
            host="ep-synthetic.us-east-2.aws.neon.tech",
            database="neondb",
            query={"sslmode": "verify-full"},
        ).render_as_string(hide_password=False)
        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", neon_direct_url)
        assert (
            assert_guard_error(allow_nonlocal_isolated=True).code
            == "neon_production_target_rejected"
        )
        neon_pooler_url = base_url.set(
            host="ep-synthetic-pooler.us-east-2.aws.neon.tech",
            database="neondb",
            query={"sslmode": "verify-full"},
        ).render_as_string(hide_password=False)
        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", neon_pooler_url)
        assert (
            assert_guard_error(
                allow_nonlocal_isolated=True,
                allow_neon_isolated_branch=True,
            ).code
            == "neon_pooler_target_rejected"
        )

        suspicious_url = base_url.set(database="production").render_as_string(hide_password=False)
        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", suspicious_url)
        assert assert_guard_error().code == "production_database_name_rejected"

        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", source_url)
        assert assert_guard_error().code == "source_target_identity_collision"
        source_check_engine = create_engine(source_url)
        try:
            with sessionmaker(bind=source_check_engine)() as session:
                assert session.execute(select(func.count()).select_from(Service)).scalar_one() == 3
        finally:
            source_check_engine.dispose()

        target_engine = create_engine(target_url)
        try:
            with target_engine.begin() as connection:
                connection.execute(text("CREATE TABLE synthetic_marker (id INTEGER PRIMARY KEY)"))
        finally:
            target_engine.dispose()
        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", target_url)
        assert assert_guard_error().code == "target_database_not_empty"
        target_check_engine = create_engine(target_url)
        try:
            with target_check_engine.connect() as connection:
                marker_exists = connection.execute(
                    text("SELECT to_regclass('public.synthetic_marker') IS NOT NULL")
                ).scalar_one()
                assert marker_exists is True
        finally:
            target_check_engine.dispose()

        unreachable_url = base_url.set(
            username="ognivar",
            password="synthetic_unreachable_password",
            host="127.0.0.1",
            port=1,
            database="ognivar_missing_target_test",
        ).render_as_string(hide_password=False)
        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", unreachable_url)
        unavailable = assert_guard_error()
        assert unavailable.code == "target_identity_unavailable"
        assert "synthetic_unreachable_password" not in json.dumps(unavailable.to_dict())
        assert target_endpoint.port != 1
        assert source_endpoint.port == target_endpoint.port
        assert seeded["api_key_plaintext"]


def test_postgres17_restore_failure_timeout_and_post_validation_failure(
    pg_admin, tmp_path, monkeypatch
):
    base_url, admin_engine = pg_admin
    with (
        _disposable_database(admin_engine, base_url, "rst") as (_source_name, source_url),
        _disposable_database(admin_engine, base_url, "rtt") as (_target_name, target_url),
    ):
        _configure_synthetic_settings(monkeypatch)
        _migrate(monkeypatch, source_url)
        source_engine = create_engine(source_url)
        source_factory = sessionmaker(bind=source_engine)
        seeded = _seed_synthetic_data(source_factory)
        source_engine.dispose()

        backup_dir = tmp_path / "backups"
        created = create_backup(
            source_env="DATABASE_URL_UNPOOLED", output_dir=backup_dir, timeout_seconds=120
        )
        artifact = backup_dir / created["artifact_name"]
        monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", target_url)
        monkeypatch.setenv("OGNIVAR_SMOKE_API_KEY", seeded["api_key_plaintext"])
        monkeypatch.setenv("OGNIVAR_SMOKE_SESSION_TOKEN", seeded["session_token"])

        real_run_tool = backup._run_tool
        restore_arguments: list[str] = []

        def run_tool_with_restore_mode(mode):
            def runner(args, *, env, timeout_seconds, tool_name, capture_stdout=False):
                if tool_name == "pg_restore" and "--single-transaction" in args:
                    restore_arguments.extend(args)
                    if mode == "failure":
                        return ToolResult(
                            returncode=1, timed_out=False, stdout_size=0, stderr_size=10
                        )
                    return ToolResult(returncode=None, timed_out=True, stdout_size=0, stderr_size=0)
                return real_run_tool(
                    args,
                    env=env,
                    timeout_seconds=timeout_seconds,
                    tool_name=tool_name,
                    capture_stdout=capture_stdout,
                )

            return runner

        for mode, expected_code in (
            ("failure", "pg_restore_failed"),
            ("timeout", "pg_restore_timeout"),
        ):
            restore_arguments.clear()
            monkeypatch.setattr(backup, "_run_tool", run_tool_with_restore_mode(mode))
            with pytest.raises(BackupError) as exc_info:
                restore_backup(
                    artifact_path=artifact,
                    target_env="OGNIVAR_RESTORE_DATABASE_URL",
                    mode="isolated-rehearsal",
                    confirm_isolated_target=True,
                    timeout_seconds=120,
                )
            assert exc_info.value.code == expected_code
            assert exc_info.value.exit_code == backup.EXIT_RESTORE_FAILED
            assert "--exit-on-error" in restore_arguments
            assert "--single-transaction" in restore_arguments
            assert "--clean" not in restore_arguments
            assert "--create" not in restore_arguments
            assert "synthetic_backup_password" not in " ".join(restore_arguments)
            target_endpoint = parse_postgres_endpoint(target_url)
            inspection = inspect_database(
                target_endpoint, connect_timeout_seconds=5, include_emptiness=True
            )
            assert inspection.is_empty is True
            assert inspection.alembic_revision is None
            with pytest.raises(BackupError) as exc_info:
                run_smoke_validation(
                    target_env="OGNIVAR_RESTORE_DATABASE_URL",
                    mode="isolated-rehearsal",
                    confirm_isolated_target=True,
                )
            assert exc_info.value.code == "post_restore_validation_failed"

        monkeypatch.setattr(backup, "_run_tool", real_run_tool)
        monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", SYNTHETIC_MFA_WRONG_KEY)
        monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
        get_settings.cache_clear()
        with pytest.raises(BackupError) as exc_info:
            restore_backup(
                artifact_path=artifact,
                target_env="OGNIVAR_RESTORE_DATABASE_URL",
                mode="isolated-rehearsal",
                confirm_isolated_target=True,
                timeout_seconds=120,
                smoke_api_key_env="OGNIVAR_SMOKE_API_KEY",
                smoke_session_token_env="OGNIVAR_SMOKE_SESSION_TOKEN",
            )
        assert exc_info.value.code == "post_restore_validation_failed"
        assert exc_info.value.exit_code == backup.EXIT_VALIDATION_FAILED
        details = exc_info.value.to_dict().get("error", {}).get("details", {})
        assert "mfa" in details.get("failed_sections", [])
        assert details.get("errors", {}).get("mfa", [])
        target_endpoint = parse_postgres_endpoint(target_url)
        restored_inspection = inspect_database(
            target_endpoint, connect_timeout_seconds=5, include_emptiness=True
        )
        assert restored_inspection.alembic_revision == "0022_mfa_lifecycle_maintenance"
        assert restored_inspection.is_empty is False

        monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", SYNTHETIC_MFA_KEY)
        get_settings.cache_clear()
        smoke = run_smoke_validation(
            target_env="OGNIVAR_RESTORE_DATABASE_URL",
            mode="isolated-rehearsal",
            confirm_isolated_target=True,
            smoke_api_key_env="OGNIVAR_SMOKE_API_KEY",
            smoke_session_token_env="OGNIVAR_SMOKE_SESSION_TOKEN",
        )
        assert smoke["status"] == "validated"
        assert smoke["validation"]["valid"] is True
        assert smoke["validation"]["mfa"]["valid"] is True
        assert smoke["validation"]["api"]["session_mfa_enabled"] is True
        final_check_engine = create_engine(target_url)
        try:
            report = validate_recovered_database(
                sessionmaker(bind=final_check_engine),
                expected_revision="0022_mfa_lifecycle_maintenance",
            )
        finally:
            final_check_engine.dispose()
        assert report["valid"] is True


def test_postgres17_encrypted_backup_verify_retention_and_rehearsal(
    pg_admin, tmp_path, monkeypatch, capsys
):
    base_url, admin_engine = pg_admin
    with (
        _disposable_database(admin_engine, base_url, "encsrc") as (_source_name, source_url),
        _disposable_database(admin_engine, base_url, "encdst") as (_target_name, target_url),
    ):
        _configure_synthetic_settings(monkeypatch)
        _migrate(monkeypatch, source_url)
        source_engine = create_engine(source_url)
        source_factory = sessionmaker(bind=source_engine, autoflush=False, expire_on_commit=False)
        try:
            seeded = _seed_synthetic_data(source_factory)
            source_engine.dispose()

            backup_dir = tmp_path / "backups"
            state_dir = tmp_path / "state"
            encryption_key = generate_backup_encryption_key()
            settings = BackupSettings(
                backup_dir=str(backup_dir),
                state_dir=str(state_dir),
                encryption_key=encryption_key,
                retention_keep_newest=1,
                retention_min_age_hours=0,
            )
            created = create_backup(
                source_env="DATABASE_URL_UNPOOLED",
                timeout_seconds=120,
                settings=settings,
            )
            assert created["status"] == "created"
            assert created["encrypted"] is True
            assert created["encryption_key_id"] == settings.key_ring.current.key_id
            artifact = backup_dir / created["artifact_name"]
            manifest = backup_dir / created["manifest_name"]
            assert artifact.is_file()
            assert artifact.read_bytes()[:5] != b"PGDMP"
            manifest_raw = manifest.read_text(encoding="utf-8")
            manifest_data = json.loads(manifest_raw)
            assert manifest_data["manifest_format_version"] == 2
            assert manifest_data["encryption_key_id"] == settings.key_ring.current.key_id
            assert encryption_key not in manifest_raw
            assert encryption_key not in artifact.name
            assert "synthetic_backup_password" not in manifest_raw
            assert "postgresql://" not in manifest_raw
            assert "postgresql+psycopg://" not in manifest_raw
            assert seeded["api_key_plaintext"] not in manifest_raw

            verified = verify_backup(artifact, timeout_seconds=60, key_ring=settings.key_ring)
            assert verified["valid"] is True
            assert verified["encrypted"] is True
            assert verified["checks"]["encryption_metadata_valid"] is True
            assert verified["checks"]["encryption_key_available"] is True
            assert verified["checks"]["encryption_authenticated"] is True
            assert verified["checks"]["plaintext_checksum_matches"] is True
            assert verified["encryption"]["key_available"] is True
            assert verified["encryption"]["authenticated"] is True

            missing_key = verify_backup(artifact, timeout_seconds=60)
            assert missing_key["valid"] is False
            assert missing_key["encryption"]["key_available"] is False
            assert any(
                error["code"] == "backup_encryption_key_unavailable"
                for error in missing_key["errors"]
            )
            wrong_ring = BackupKeyRing.from_values(generate_backup_encryption_key())
            wrong_key = verify_backup(artifact, timeout_seconds=60, key_ring=wrong_ring)
            assert wrong_key["valid"] is False
            assert wrong_key["checks"]["encryption_key_available"] is False

            retention = run_retention(
                settings=settings,
                apply=True,
                keep_newest=1,
                min_age_hours=0,
            )
            assert retention["valid_backups"] == 1
            assert retention["deleted_artifacts"] == []
            assert artifact.exists()
            assert manifest.exists()

            wrong_key_rehearsal = rehearse_backup(
                artifact_path=artifact,
                target_env="OGNIVAR_RESTORE_DATABASE_URL",
                mode="isolated-rehearsal",
                confirm_isolated_target=True,
                timeout_seconds=120,
                settings=settings,
                key_ring=wrong_ring,
            )
            assert wrong_key_rehearsal["status"] == "failed"
            assert wrong_key_rehearsal["encryption_verification_result"]["valid"] is False
            assert wrong_key_rehearsal["exit_code"] == backup.EXIT_VERIFY_FAILED

            monkeypatch.setenv("OGNIVAR_RESTORE_DATABASE_URL", target_url)
            monkeypatch.setenv("OGNIVAR_SMOKE_API_KEY", seeded["api_key_plaintext"])
            monkeypatch.setenv("OGNIVAR_SMOKE_SESSION_TOKEN", seeded["session_token"])
            report_path = tmp_path / "rehearsal-report.json"
            report = rehearse_backup(
                select_latest=True,
                report_path=report_path,
                target_env="OGNIVAR_RESTORE_DATABASE_URL",
                mode="isolated-rehearsal",
                confirm_isolated_target=True,
                timeout_seconds=120,
                smoke_api_key_env="OGNIVAR_SMOKE_API_KEY",
                smoke_session_token_env="OGNIVAR_SMOKE_SESSION_TOKEN",
                settings=settings,
            )
            assert report["status"] == "passed"
            assert report["final_status"] == "rehearsal_passed"
            assert report["rehearsal_classification"] == (
                "isolated_rehearsal_not_production_recovery"
            )
            assert report["production_recovery_performed"] is False
            assert report["production_recovery_verified"] is False
            assert report["backup_identifier"] == created["artifact_name"]
            assert report["backup_creation_timestamp"] == created["created_at"]
            assert report["verification_result"]["valid"] is True
            assert report["encryption_verification_result"] == {
                "required": True,
                "valid": True,
                "key_id": settings.key_ring.current.key_id,
                "key_available": True,
                "authenticated": True,
                "plaintext_checksum_matches": True,
                "error_code": None,
            }
            assert report["restore_result"]["status"] == "restored"
            assert report["restore_result"]["encryption"]["encrypted"] is True
            assert report["database_consistency_result"]["valid"] is True
            assert report["database_consistency_result"]["status"] == "passed"
            assert report["app_recovery_checks"]["valid"] is True
            assert report["app_recovery_checks"]["sections"]["worker"]["scheduled_backups"] == 0
            assert report["target_scope"] == "local_isolated_target"
            assert report["total_recovery_duration_seconds"] > 0
            assert report["exit_code"] == backup.EXIT_OK
            stored_report = json.loads(report_path.read_text(encoding="utf-8"))
            assert stored_report == report
            serialized_report = report_path.read_text(encoding="utf-8")
            assert encryption_key not in serialized_report
            assert seeded["api_key_plaintext"] not in serialized_report
            assert seeded["session_token"] not in serialized_report
            assert "synthetic_backup_password" not in serialized_report
            if os.name != "nt":
                assert report_path.stat().st_mode & 0o777 == 0o600

            target_engine = create_engine(target_url)
            try:
                with target_engine.connect() as connection:
                    restored_services = connection.execute(
                        select(func.count()).select_from(Service)
                    ).scalar_one()
                    assert restored_services == seeded["expected_counts"]["services"]
            finally:
                target_engine.dispose()

            captured = capsys.readouterr()
            assert encryption_key not in captured.out + captured.err
            assert seeded["api_key_plaintext"] not in captured.out + captured.err
            assert seeded["session_token"] not in captured.out + captured.err
        finally:
            source_engine.dispose()
