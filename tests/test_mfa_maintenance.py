import json
import logging
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app import mfa_maintenance
from app.config import get_settings
from app.mfa_crypto import generate_recovery_codes
from app.mfa_maintenance import (
    prune_expired_mfa_challenges,
    prune_pending_mfa_enrollments,
    run_mfa_maintenance,
)
from app.models import (
    AuditEvent,
    Base,
    MFACredential,
    MFALoginChallenge,
    MFARecoveryCode,
    User,
    UserSession,
)
from app.observability import JsonLogFormatter
from app.worker import _prune_mfa_maintenance, run_forever, run_once

DEFAULT_ORGANIZATION_ID = "test-default-organization"
NOW = datetime(2026, 2, 1, 12, 0, tzinfo=UTC)


def _create_user(session_factory, *, created_at=NOW):
    user_id = str(uuid.uuid4())
    with session_factory() as session:
        session.add(
            User(
                id=user_id,
                email=f"maintenance-{uuid.uuid4().hex[:10]}@example.test",
                display_name="Maintenance Test User",
                password_hash="$argon2id$test-only",
                created_at=created_at,
            )
        )
        session.commit()
    return user_id


def _add_challenge(
    session_factory,
    user_id,
    *,
    expires_at,
    created_at=None,
    consumed_at=None,
    revoked_at=None,
    attempt_count=0,
):
    challenge_id = str(uuid.uuid4())
    with session_factory() as session:
        session.add(
            MFALoginChallenge(
                id=challenge_id,
                user_id=user_id,
                organization_id=DEFAULT_ORGANIZATION_ID,
                token_hash=f"{uuid.uuid4().hex}{uuid.uuid4().hex}",
                created_at=created_at or NOW,
                expires_at=expires_at,
                consumed_at=consumed_at,
                revoked_at=revoked_at,
                attempt_count=attempt_count,
            )
        )
        session.commit()
    return challenge_id


def _add_credential(
    session_factory,
    user_id,
    *,
    confirmed: bool,
    updated_at,
    recovery_codes: int = 0,
):
    credential_id = str(uuid.uuid4())
    _display_codes, code_hashes = (
        generate_recovery_codes(recovery_codes) if recovery_codes else ([], [])
    )
    with session_factory() as session:
        session.add(
            MFACredential(
                id=credential_id,
                user_id=user_id,
                secret_ciphertext="mfa1:testkeyid:testpayload",
                created_at=updated_at,
                updated_at=updated_at,
                confirmed_at=updated_at if confirmed else None,
                last_used_at=updated_at if confirmed else None,
                last_used_totp_counter=0 if confirmed else None,
            )
        )
        for code_hash in code_hashes:
            session.add(
                MFARecoveryCode(
                    credential_id=credential_id,
                    code_hash=code_hash,
                    created_at=updated_at,
                )
            )
        session.commit()
    return credential_id


def _challenge_ids(session_factory):
    with session_factory() as session:
        return set(session.scalars(select(MFALoginChallenge.id)))


def test_challenge_cleanup_deletes_only_unusable_rows_past_retention(session_factory):
    user_id = _create_user(session_factory)
    active_id = _add_challenge(session_factory, user_id, expires_at=NOW + timedelta(minutes=5))
    expired_recent_id = _add_challenge(
        session_factory, user_id, expires_at=NOW - timedelta(hours=1)
    )
    expired_old_id = _add_challenge(
        session_factory,
        user_id,
        created_at=NOW - timedelta(hours=30),
        expires_at=NOW - timedelta(hours=25),
    )
    consumed_recent_id = _add_challenge(
        session_factory,
        user_id,
        expires_at=NOW + timedelta(minutes=5),
        consumed_at=NOW - timedelta(hours=1),
    )
    consumed_old_id = _add_challenge(
        session_factory,
        user_id,
        expires_at=NOW + timedelta(minutes=5),
        consumed_at=NOW - timedelta(hours=25),
    )
    revoked_recent_id = _add_challenge(
        session_factory,
        user_id,
        expires_at=NOW - timedelta(hours=1),
        revoked_at=NOW - timedelta(hours=1),
    )
    revoked_attempt_exhausted_old_id = _add_challenge(
        session_factory,
        user_id,
        created_at=NOW - timedelta(hours=30),
        expires_at=NOW - timedelta(hours=25),
        revoked_at=NOW - timedelta(hours=25),
        attempt_count=5,
    )

    deleted = prune_expired_mfa_challenges(
        session_factory, retention_hours=24, batch_size=100, now=NOW
    )

    assert deleted == 3
    assert _challenge_ids(session_factory) == {
        active_id,
        expired_recent_id,
        consumed_recent_id,
        revoked_recent_id,
    }
    assert expired_old_id not in _challenge_ids(session_factory)
    assert consumed_old_id not in _challenge_ids(session_factory)
    assert revoked_attempt_exhausted_old_id not in _challenge_ids(session_factory)


def test_challenge_cleanup_is_bounded_and_idempotent(session_factory):
    user_id = _create_user(session_factory)
    old_ids = {
        _add_challenge(
            session_factory,
            user_id,
            created_at=NOW - timedelta(hours=30),
            expires_at=NOW - timedelta(hours=25),
        )
        for _ in range(5)
    }

    assert (
        prune_expired_mfa_challenges(session_factory, retention_hours=24, batch_size=2, now=NOW)
        == 2
    )
    remaining = _challenge_ids(session_factory)
    assert len(remaining) == 3
    assert remaining < old_ids
    assert (
        prune_expired_mfa_challenges(session_factory, retention_hours=24, batch_size=2, now=NOW)
        == 2
    )
    assert (
        prune_expired_mfa_challenges(session_factory, retention_hours=24, batch_size=2, now=NOW)
        == 1
    )
    assert (
        prune_expired_mfa_challenges(session_factory, retention_hours=24, batch_size=2, now=NOW)
        == 0
    )
    assert _challenge_ids(session_factory) == set()


def test_pending_enrollment_cleanup_deletes_only_abandoned_unconfirmed_credentials(
    session_factory,
):
    pending_old_user = _create_user(session_factory)
    pending_recent_user = _create_user(session_factory)
    confirmed_old_user = _create_user(session_factory)
    pending_old_id = _add_credential(
        session_factory,
        pending_old_user,
        confirmed=False,
        updated_at=NOW - timedelta(hours=25),
        recovery_codes=3,
    )
    pending_recent_id = _add_credential(
        session_factory,
        pending_recent_user,
        confirmed=False,
        updated_at=NOW - timedelta(hours=1),
        recovery_codes=2,
    )
    confirmed_old_id = _add_credential(
        session_factory,
        confirmed_old_user,
        confirmed=True,
        updated_at=NOW - timedelta(hours=48),
        recovery_codes=2,
    )
    with session_factory() as session:
        session.add(
            UserSession(
                id=str(uuid.uuid4()),
                user_id=pending_old_user,
                organization_id=DEFAULT_ORGANIZATION_ID,
                token_hash=f"{uuid.uuid4().hex}{uuid.uuid4().hex}",
                created_at=NOW - timedelta(hours=30),
                expires_at=NOW + timedelta(hours=2),
            )
        )
        session.add(
            AuditEvent(
                id=str(uuid.uuid4()),
                organization_id=DEFAULT_ORGANIZATION_ID,
                actor_user_id=pending_old_user,
                action="mfa.enrollment_started",
                target_type="user",
                target_id=pending_old_user,
                details={},
                created_at=NOW - timedelta(hours=30),
            )
        )
        session.commit()

    deleted = prune_pending_mfa_enrollments(
        session_factory, retention_hours=24, batch_size=100, now=NOW
    )

    assert deleted == 1
    with session_factory() as session:
        assert session.get(MFACredential, pending_old_id) is None
        assert (
            session.scalar(
                select(MFARecoveryCode).where(MFARecoveryCode.credential_id == pending_old_id)
            )
            is None
        )
        assert session.get(MFACredential, pending_recent_id) is not None
        assert session.get(MFACredential, confirmed_old_id) is not None
        assert (
            len(
                list(
                    session.scalars(
                        select(MFARecoveryCode).where(
                            MFARecoveryCode.credential_id == confirmed_old_id
                        )
                    )
                )
            )
            == 2
        )
        assert session.scalar(select(UserSession)) is not None
        assert session.scalar(select(AuditEvent)) is not None
    assert (
        prune_pending_mfa_enrollments(session_factory, retention_hours=24, batch_size=100, now=NOW)
        == 0
    )


def test_pending_cleanup_does_not_delete_recently_confirmed_or_replaced_credential(
    tmp_path, monkeypatch
):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'stale-confirmation.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    isolated_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    try:
        user_id = _create_user(isolated_factory)
        credential_id = _add_credential(
            isolated_factory,
            user_id,
            confirmed=False,
            updated_at=NOW - timedelta(hours=30),
            recovery_codes=2,
        )
        real_select = mfa_maintenance._select_batch_for_delete
        racing_done = False

        def racing_select(session, statement):
            nonlocal racing_done
            ids = real_select(session, statement)
            if ids and not racing_done:
                racing_done = True
                with isolated_factory() as other_session:
                    credential = other_session.get(MFACredential, ids[0])
                    credential.confirmed_at = NOW
                    other_session.commit()
            return ids

        monkeypatch.setattr(mfa_maintenance, "_select_batch_for_delete", racing_select)
        deleted = prune_pending_mfa_enrollments(
            isolated_factory, retention_hours=24, batch_size=100, now=NOW
        )
        assert deleted == 0
        with isolated_factory() as session:
            credential = session.get(MFACredential, credential_id)
            assert credential is not None
            assert credential.confirmed_at is not None
            assert (
                len(
                    list(
                        session.scalars(
                            select(MFARecoveryCode).where(
                                MFARecoveryCode.credential_id == credential_id
                            )
                        )
                    )
                )
                == 2
            )
    finally:
        engine.dispose()


def test_pending_cleanup_bounded_batches_and_never_touches_confirmed_replacement(
    session_factory,
):
    ids = []
    for _ in range(4):
        user_id = _create_user(session_factory)
        ids.append(
            _add_credential(
                session_factory,
                user_id,
                confirmed=False,
                updated_at=NOW - timedelta(hours=30),
            )
        )
    replacement_user_id = _create_user(session_factory)
    confirmed_replacement_id = _add_credential(
        session_factory,
        replacement_user_id,
        confirmed=True,
        updated_at=NOW - timedelta(hours=30),
    )
    removed = 0
    for _ in range(5):
        removed += prune_pending_mfa_enrollments(
            session_factory, retention_hours=24, batch_size=2, now=NOW
        )
    assert removed == 4
    with session_factory() as session:
        assert session.get(MFACredential, confirmed_replacement_id) is not None
        assert all(session.get(MFACredential, credential_id) is None for credential_id in ids)


def test_run_mfa_maintenance_uses_configured_retention_and_batch(session_factory, monkeypatch):
    user_id = _create_user(session_factory)
    _add_challenge(
        session_factory,
        user_id,
        created_at=NOW - timedelta(hours=30),
        expires_at=NOW - timedelta(hours=25),
    )
    _add_credential(
        session_factory,
        _create_user(session_factory),
        confirmed=False,
        updated_at=NOW - timedelta(hours=25),
    )
    monkeypatch.setenv("OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS", "1")
    monkeypatch.setenv("OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS", "1")
    monkeypatch.setenv("OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE", "10")
    get_settings.cache_clear()
    try:
        summary = run_mfa_maintenance(session_factory, now=NOW)
        assert summary.pruned_challenges == 1
        assert summary.pruned_pending_enrollments == 1
    finally:
        get_settings.cache_clear()


def test_mfa_maintenance_settings_defaults_and_bounds(monkeypatch):
    monkeypatch.delenv("OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS", raising=False)
    monkeypatch.delenv("OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS", raising=False)
    monkeypatch.delenv("OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE", raising=False)
    get_settings.cache_clear()
    settings = get_settings()
    assert settings.mfa_challenge_retention_hours == 24
    assert settings.mfa_pending_enrollment_retention_hours == 24
    assert settings.mfa_maintenance_batch_size == 500

    for variable, invalid_value in (
        ("OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS", "0"),
        ("OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS", "721"),
        ("OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS", "0"),
        ("OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS", "721"),
        ("OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE", "0"),
        ("OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE", "5001"),
    ):
        monkeypatch.setenv(variable, invalid_value)
        get_settings.cache_clear()
        with pytest.raises(ValueError):
            get_settings()
    monkeypatch.delenv("OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS", raising=False)
    monkeypatch.delenv("OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS", raising=False)
    monkeypatch.delenv("OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE", raising=False)
    get_settings.cache_clear()


@pytest.mark.parametrize("retention_hours", [0, 721, -1])
def test_cleanup_rejects_invalid_retention(session_factory, retention_hours):
    with pytest.raises(ValueError, match="between 1 and 720"):
        prune_expired_mfa_challenges(session_factory, retention_hours=retention_hours, now=NOW)
    with pytest.raises(ValueError, match="between 1 and 720"):
        prune_pending_mfa_enrollments(session_factory, retention_hours=retention_hours, now=NOW)


@pytest.mark.parametrize("batch_size", [0, -1])
def test_cleanup_rejects_invalid_batch_size(session_factory, batch_size):
    with pytest.raises(ValueError, match="positive"):
        prune_expired_mfa_challenges(
            session_factory, retention_hours=24, batch_size=batch_size, now=NOW
        )
    with pytest.raises(ValueError, match="positive"):
        prune_pending_mfa_enrollments(
            session_factory, retention_hours=24, batch_size=batch_size, now=NOW
        )


def test_cleanup_rejects_unbounded_batch_size(session_factory):
    with pytest.raises(ValueError, match="at most 5000"):
        prune_expired_mfa_challenges(session_factory, retention_hours=24, batch_size=5001, now=NOW)
    with pytest.raises(ValueError, match="at most 5000"):
        prune_pending_mfa_enrollments(session_factory, retention_hours=24, batch_size=5001, now=NOW)


def test_worker_run_once_runs_mfa_cleanup_and_preserves_monitoring(session_factory, monkeypatch):
    real_now = datetime.now(UTC)
    user_id = _create_user(session_factory, created_at=real_now - timedelta(hours=30))
    _add_challenge(
        session_factory,
        user_id,
        created_at=real_now - timedelta(hours=30),
        expires_at=real_now - timedelta(hours=25),
    )
    active_id = _add_challenge(
        session_factory,
        user_id,
        created_at=real_now - timedelta(hours=1),
        expires_at=real_now + timedelta(minutes=5),
    )
    _add_credential(
        session_factory,
        _create_user(session_factory, created_at=real_now - timedelta(hours=30)),
        confirmed=False,
        updated_at=real_now - timedelta(hours=25),
    )
    scheduled = []

    monkeypatch.setattr(
        "app.worker.get_settings",
        lambda: SimpleNamespace(
            max_check_batch=50,
            worker_lease_seconds=90,
            telemetry_retention_days=90,
            mfa_challenge_retention_hours=24,
            mfa_pending_enrollment_retention_hours=24,
            mfa_maintenance_batch_size=100,
        ),
    )
    monkeypatch.setattr("app.worker.prune_expired_telemetry", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker.prune_expired_rate_limits", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker.evaluate_due_slo_alerts", lambda *_a, **_k: 0)
    monkeypatch.setattr(
        "app.worker.schedule_due_checks",
        lambda *_a, **_k: scheduled.append("scheduled") or 1,
    )
    monkeypatch.setattr("app.worker.process_one_job", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_escalation", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_notification", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_email_notification", lambda *_a, **_k: False)

    summary = run_once(
        session_factory,
        max_check_jobs=0,
        max_notification_jobs=0,
        max_email_notification_jobs=0,
        max_escalation_jobs=0,
        max_slo_alert_policies=0,
        max_runtime_seconds=5,
    )

    assert summary.pruned_mfa_challenges == 1
    assert summary.pruned_mfa_pending_enrollments == 1
    assert summary.scheduled_checks == 1
    assert scheduled == ["scheduled"]
    assert _challenge_ids(session_factory) == {active_id}


def test_worker_mfa_cleanup_failure_is_isolated_and_logged_without_secrets(
    session_factory, monkeypatch, caplog
):
    def failing_challenges(*_args, **_kwargs):
        raise RuntimeError("postgresql://user:secret@host/db secret-token")

    pending_calls = []

    def pending_cleanup(*_args, **kwargs):
        pending_calls.append(kwargs)
        return 2

    monkeypatch.setattr(
        "app.worker.get_settings",
        lambda: SimpleNamespace(
            max_check_batch=50,
            worker_lease_seconds=90,
            telemetry_retention_days=90,
            mfa_challenge_retention_hours=24,
            mfa_pending_enrollment_retention_hours=24,
            mfa_maintenance_batch_size=100,
        ),
    )
    monkeypatch.setattr("app.worker.prune_expired_telemetry", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker.prune_expired_rate_limits", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker.prune_expired_mfa_challenges", failing_challenges)
    monkeypatch.setattr("app.worker.prune_pending_mfa_enrollments", pending_cleanup)
    monkeypatch.setattr("app.worker.evaluate_due_slo_alerts", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker.schedule_due_checks", lambda *_a, **_k: 1)
    monkeypatch.setattr("app.worker.process_one_job", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_escalation", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_notification", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_email_notification", lambda *_a, **_k: False)
    caplog.set_level(logging.WARNING, logger="ognivar_monitor.worker")

    summary = run_once(
        session_factory,
        max_check_jobs=0,
        max_notification_jobs=0,
        max_email_notification_jobs=0,
        max_escalation_jobs=0,
        max_slo_alert_policies=0,
        max_runtime_seconds=5,
    )

    assert summary.pruned_mfa_challenges == 0
    assert summary.pruned_mfa_pending_enrollments == 2
    assert summary.scheduled_checks == 1
    assert pending_calls and pending_calls[0]["retention_hours"] == 24
    failure_records = [
        record for record in caplog.records if record.event == "mfa.maintenance.failed"
    ]
    assert len(failure_records) == 1
    assert failure_records[0].task == "challenges"
    assert failure_records[0].error_type == "RuntimeError"
    formatted = json.loads(JsonLogFormatter().format(failure_records[0]))
    assert formatted["event"] == "mfa.maintenance.failed"
    assert formatted["task"] == "challenges"
    assert formatted["error_type"] == "RuntimeError"
    assert "secret" not in caplog.text
    assert "postgresql://" not in caplog.text
    assert "secret" not in json.dumps(formatted)
    assert "postgresql://" not in json.dumps(formatted)


def test_worker_forever_schedules_bounded_mfa_cleanup(session_factory, monkeypatch):
    class StopAfterWait:
        def __init__(self):
            self.waits = 0

        def is_set(self):
            return self.waits >= 1

        def wait(self, _timeout):
            self.waits += 1
            return True

    cleanup_calls = []
    monkeypatch.setattr("app.worker.time.monotonic", lambda: 1000.0)
    monkeypatch.setattr(
        "app.worker.get_settings",
        lambda: SimpleNamespace(
            max_check_batch=50,
            worker_lease_seconds=90,
            worker_poll_seconds=1.0,
            telemetry_retention_days=90,
        ),
    )
    monkeypatch.setattr("app.worker.prune_expired_telemetry", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker.prune_expired_rate_limits", lambda *_a, **_k: 0)
    monkeypatch.setattr(
        "app.worker._prune_mfa_maintenance",
        lambda factory, settings: cleanup_calls.append((factory, settings)) or (0, 0),
    )
    monkeypatch.setattr("app.worker.schedule_due_checks", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker.evaluate_due_slo_alerts", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker.process_one_job", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_escalation", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_notification", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_email_notification", lambda *_a, **_k: False)

    run_forever(StopAfterWait(), session_factory)

    assert len(cleanup_calls) == 1
    assert cleanup_calls[0][0] is session_factory


def test_worker_mfa_cleanup_helper_uses_defaults_for_partial_settings(session_factory, monkeypatch):
    monkeypatch.setattr(
        "app.worker.prune_expired_mfa_challenges",
        lambda _factory, **kwargs: kwargs["retention_hours"] == 24 and kwargs["batch_size"] == 500,
    )
    monkeypatch.setattr(
        "app.worker.prune_pending_mfa_enrollments",
        lambda _factory, **kwargs: kwargs["retention_hours"] == 24 and kwargs["batch_size"] == 500,
    )
    assert _prune_mfa_maintenance(session_factory, SimpleNamespace()) == (True, True)
