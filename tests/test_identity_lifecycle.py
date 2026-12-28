import logging
from datetime import UTC, datetime, timedelta

import pytest
from argon2.exceptions import VerifyMismatchError
from sqlalchemy import func, select

from app.auth import hash_token
from app.config import get_settings
from app.email_notification_worker import process_one_email_notification
from app.email_notifications import identity_email_delivery_configured
from app.identity import password_hasher
from app.identity_tokens import derive_identity_token
from app.models import (
    AuditEvent,
    EmailVerificationToken,
    IdentityEmailDelivery,
    Organization,
    OrganizationMembership,
    PasswordResetToken,
    RateLimitBucket,
    User,
    UserSession,
)

PASSWORD = "initial-secure-passphrase"
NEW_PASSWORD = "replacement-secure-passphrase"
BOOTSTRAP_HEADERS = {"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"}


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _bootstrap(client, *, email="owner@example.com", slug="default"):
    response = client.post(
        "/api/v1/auth/bootstrap-owner",
        headers=BOOTSTRAP_HEADERS,
        json={
            "organization_slug": slug,
            "email": email,
            "display_name": "Organisation Owner",
            "password": PASSWORD,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _use_bearer(client, token):
    client.headers.pop("X-API-Key", None)
    client.headers.pop("Authorization", None)
    client.headers["Authorization"] = f"Bearer {token}"


def _clear_auth(client):
    client.headers.pop("X-API-Key", None)
    client.headers.pop("Authorization", None)


def _configure_email(
    monkeypatch,
    *,
    base_url="https://app.example.test/actions",
    api_key="test-resend-key",
    sender="OGNIVAR Tests <notifications@example.test>",
):
    if api_key is None:
        monkeypatch.delenv("OGNIVAR_EMAIL_API_KEY", raising=False)
    else:
        monkeypatch.setenv("OGNIVAR_EMAIL_API_KEY", api_key)
    if sender is None:
        monkeypatch.delenv("OGNIVAR_EMAIL_FROM", raising=False)
    else:
        monkeypatch.setenv("OGNIVAR_EMAIL_FROM", sender)
    if base_url is None:
        monkeypatch.delenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", raising=False)
    else:
        monkeypatch.setenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", base_url)
    get_settings.cache_clear()


def _password_matches(password_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def _derive(purpose: str, token_id: str) -> str:
    return derive_identity_token(purpose, token_id, get_settings().ognivar_identity_token_key)


def _verify_user(client, session_factory, access_token: str) -> None:
    _use_bearer(client, access_token)
    requested = client.post("/api/v1/auth/email-verification/request")
    assert requested.status_code == 202, requested.text
    with session_factory() as session:
        token = session.scalar(
            select(EmailVerificationToken)
            .where(EmailVerificationToken.consumed_at.is_(None))
            .order_by(EmailVerificationToken.created_at.desc())
        )
        assert token is not None
        raw_token = _derive("email_verification", token.id)
    confirmed = client.post(
        "/api/v1/auth/email-verification/confirm",
        json={"token": raw_token},
    )
    assert confirmed.status_code == 200, confirmed.text


def _create_user_with_membership(
    session_factory,
    *,
    user_id: str,
    email: str,
    organization_id: str = "test-default-organization",
    role: str = "viewer",
    verified: bool = True,
    disabled: bool = False,
    session_token: str | None = None,
    membership_id: str | None = None,
):
    now = datetime.now(UTC)
    with session_factory() as session:
        user = User(
            id=user_id,
            email=email,
            display_name="Lifecycle Test User",
            password_hash=password_hasher.hash(PASSWORD),
            created_at=now,
            email_verified_at=now if verified else None,
            disabled_at=now if disabled else None,
        )
        session.add(user)
        session.flush()
        session.add(
            OrganizationMembership(
                id=membership_id or f"{user_id}-membership",
                organization_id=organization_id,
                user_id=user_id,
                role=role,
                created_at=now,
                updated_at=now,
            )
        )
        if session_token is not None:
            session.add(
                UserSession(
                    user_id=user_id,
                    organization_id=organization_id,
                    token_hash=hash_token(session_token),
                    created_at=now,
                    expires_at=now + timedelta(hours=2),
                )
            )
        session.commit()


def test_email_verification_request_confirm_and_replacement(client, session_factory, monkeypatch):
    _configure_email(monkeypatch)
    owner = _bootstrap(client)
    owner_token = owner["token"]
    _use_bearer(client, owner_token)

    initial = client.get("/api/v1/auth/me")
    assert initial.status_code == 200
    assert initial.json()["user"]["email_verified"] is False
    assert initial.json()["user"]["email_verified_at"] is None

    first_request = client.post("/api/v1/auth/email-verification/request")
    assert first_request.status_code == 202
    assert first_request.json() == {
        "detail": (
            "If your email address requires verification, a verification message has been queued."
        )
    }

    with session_factory() as session:
        first_token = session.scalar(
            select(EmailVerificationToken).where(
                EmailVerificationToken.user_id == owner["user"]["id"]
            )
        )
        assert first_token is not None
        first_delivery = session.scalars(select(IdentityEmailDelivery)).first()
        assert first_delivery.status == "queued"
        assert first_delivery.event_type == "email_verification"
        assert first_delivery.token_id == first_token.id
        first_raw = _derive("email_verification", first_token.id)
        assert first_token.token_hash == hash_token(first_raw)
        assert first_token.token_hash != first_raw
        assert first_token.email == "owner@example.com"
        assert first_raw not in str(first_token.token_hash)
        assert first_token.expires_at > first_token.created_at
        lifetime = _as_utc(first_token.expires_at) - _as_utc(first_token.created_at)
        assert timedelta(minutes=29) < lifetime < timedelta(minutes=31)
        assert "owner@example.com" not in str(first_delivery.payload)
        assert first_raw not in str(first_delivery.payload)
        first_token_id = first_token.id
        first_delivery_id = first_delivery.id

    second_request = client.post("/api/v1/auth/email-verification/request")
    assert second_request.status_code == 202
    with session_factory() as session:
        old_token = session.get(EmailVerificationToken, first_token_id)
        assert old_token.revoked_at is not None
        old_delivery = session.get(IdentityEmailDelivery, first_delivery_id)
        assert old_delivery.status == "cancelled"
        new_token = session.scalar(
            select(EmailVerificationToken).where(
                EmailVerificationToken.user_id == owner["user"]["id"],
                EmailVerificationToken.revoked_at.is_(None),
            )
        )
        assert new_token is not None
        assert new_token.id != first_token_id
        second_raw = _derive("email_verification", new_token.id)

    _clear_auth(client)
    superseded = client.post(
        "/api/v1/auth/email-verification/confirm",
        json={"token": first_raw},
    )
    assert superseded.status_code == 400
    assert superseded.json()["detail"] == "Verification token is invalid, expired or already used"

    confirmed = client.post(
        "/api/v1/auth/email-verification/confirm",
        json={"token": second_raw},
    )
    assert confirmed.status_code == 200
    assert confirmed.json()["detail"] == "Email address verified."

    _use_bearer(client, owner_token)
    current = client.get("/api/v1/auth/me")
    assert current.status_code == 200
    assert current.json()["user"]["email_verified"] is True
    assert current.json()["user"]["email_verified_at"] is not None

    replay = client.post(
        "/api/v1/auth/email-verification/confirm",
        json={"token": second_raw},
    )
    assert replay.status_code == 400

    with session_factory() as session:
        token_rows = list(
            session.scalars(
                select(EmailVerificationToken).where(
                    EmailVerificationToken.user_id == owner["user"]["id"]
                )
            )
        )
        assert len(token_rows) == 2
        assert sum(row.consumed_at is not None for row in token_rows) == 1
        audit_details = " ".join(
            str(event.details)
            for event in session.scalars(
                select(AuditEvent).where(AuditEvent.organization_id == "test-default-organization")
            )
        )
        assert first_raw not in audit_details
        assert second_raw not in audit_details
        actions = {
            event.action
            for event in session.scalars(
                select(AuditEvent).where(AuditEvent.organization_id == "test-default-organization")
            )
        }
        assert {
            "identity.email_verification_requested",
            "identity.email_verification_tokens_superseded",
            "identity.email_verified",
        } <= actions


def test_email_verification_expired_email_change_and_redirect_rejection(
    client, session_factory, monkeypatch
):
    _configure_email(monkeypatch)
    owner = _bootstrap(client)
    _use_bearer(client, owner["token"])

    rejected_redirect = client.post(
        "/api/v1/auth/email-verification/request",
        json={"redirect_url": "https://attacker.example/redirect"},
    )
    assert rejected_redirect.status_code == 422

    assert client.post("/api/v1/auth/email-verification/request").status_code == 202
    with session_factory() as session:
        token = session.scalars(select(EmailVerificationToken)).first()
        token.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()
        raw_token = _derive("email_verification", token.id)

    _clear_auth(client)
    expired = client.post(
        "/api/v1/auth/email-verification/confirm",
        json={"token": raw_token},
    )
    assert expired.status_code == 400

    _use_bearer(client, owner["token"])
    assert client.post("/api/v1/auth/email-verification/request").status_code == 202
    with session_factory() as session:
        active = session.scalar(
            select(EmailVerificationToken).where(EmailVerificationToken.revoked_at.is_(None))
        )
        raw_changed = _derive("email_verification", active.id)
        user = session.get(User, owner["user"]["id"])
        user.email = "changed@example.com"
        session.commit()

    changed = client.post(
        "/api/v1/auth/email-verification/confirm",
        json={"token": raw_changed},
    )
    assert changed.status_code == 400
    with session_factory() as session:
        user = session.get(User, owner["user"]["id"])
        assert user.email_verified_at is None


def test_email_verification_does_not_grant_additional_permissions(client, session_factory):
    owner = _bootstrap(client)
    _use_bearer(client, owner["token"])
    invitation = client.post(
        "/api/v1/invitations",
        json={"email": "viewer@example.com", "role": "viewer"},
    ).json()
    accepted = client.post(
        "/api/v1/invitations/accept",
        json={
            "token": invitation["token"],
            "display_name": "Read Only",
            "password": PASSWORD,
        },
    )
    assert accepted.status_code == 201
    viewer_token = accepted.json()["token"]
    _verify_user(client, session_factory, viewer_token)
    _use_bearer(client, viewer_token)
    assert client.get("/api/v1/services").status_code == 200
    assert client.get("/api/v1/members").status_code == 403
    assert client.get("/api/v1/auth/me").json()["role"] == "viewer"


def test_email_verification_requires_authentication(client):
    _clear_auth(client)
    assert client.post("/api/v1/auth/email-verification/request").status_code == 401


def test_password_reset_request_is_enumeration_safe_and_skips_ineligible(
    client, session_factory, monkeypatch
):
    _configure_email(monkeypatch)
    _create_user_with_membership(
        session_factory,
        user_id="verified-user",
        email="verified@example.com",
    )
    _create_user_with_membership(
        session_factory,
        user_id="unverified-user",
        email="unverified@example.com",
        verified=False,
    )
    _create_user_with_membership(
        session_factory,
        user_id="disabled-user",
        email="disabled@example.com",
        verified=True,
        disabled=True,
    )
    _clear_auth(client)

    responses = []
    for email in (
        "missing@example.com",
        "unverified@example.com",
        "disabled@example.com",
        "verified@example.com",
    ):
        response = client.post("/api/v1/auth/password-reset/request", json={"email": email})
        assert response.status_code == 202, response.text
        responses.append(response.json())
    assert all(body == responses[0] for body in responses)
    assert responses[0] == {
        "detail": (
            "If an eligible account exists for that email, "
            "a password reset message has been queued."
        )
    }

    with session_factory() as session:
        tokens = list(session.scalars(select(PasswordResetToken)))
        assert len(tokens) == 1
        assert tokens[0].user_id == "verified-user"
        assert tokens[0].email == "verified@example.com"
        assert tokens[0].expires_at > tokens[0].created_at
        lifetime = _as_utc(tokens[0].expires_at) - _as_utc(tokens[0].created_at)
        assert timedelta(minutes=29) < lifetime < timedelta(minutes=31)
        raw_token = _derive("password_reset", tokens[0].id)
        assert tokens[0].token_hash == hash_token(raw_token)
        delivery = session.scalars(select(IdentityEmailDelivery)).first()
        assert delivery.user_id == "verified-user"
        assert delivery.event_type == "password_reset"
        assert "verified@example.com" not in str(delivery.payload)
        assert raw_token not in str(delivery.payload)
        audit_user_ids = {
            event.target_id
            for event in session.scalars(
                select(AuditEvent).where(AuditEvent.action == "identity.password_reset_requested")
            )
        }
        assert audit_user_ids == {"verified-user"}
        assert session.scalar(select(func.count(OrganizationMembership.id))) == 3

    invalid = client.post("/api/v1/auth/password-reset/request", json={"email": "not-an-email"})
    assert invalid.status_code == 422


def test_password_reset_confirm_updates_hash_and_revokes_all_sessions_across_orgs(
    client, session_factory, monkeypatch
):
    _configure_email(monkeypatch)
    owner = _bootstrap(client)
    owner_id = owner["user"]["id"]
    owner_token = owner["token"]
    _verify_user(client, session_factory, owner_token)

    _use_bearer(client, owner_token)
    second_login = client.post(
        "/api/v1/auth/login",
        json={"organization_slug": "default", "email": "owner@example.com", "password": PASSWORD},
    )
    assert second_login.status_code == 200
    second_token = second_login.json()["token"]

    now = datetime.now(UTC)
    with session_factory() as session:
        other_org = Organization(
            id="second-organization",
            name="Second Organization",
            slug="second",
            created_at=now,
        )
        session.add(other_org)
        session.flush()
        session.add(
            OrganizationMembership(
                id="owner-second-membership",
                organization_id="second-organization",
                user_id=owner_id,
                role="owner",
                created_at=now,
                updated_at=now,
            )
        )
        other_org_token = "ogns_other_organization_session_token"
        session.add(
            UserSession(
                user_id=owner_id,
                organization_id="second-organization",
                token_hash=hash_token(other_org_token),
                created_at=now,
                expires_at=now + timedelta(hours=2),
            )
        )
        session.commit()

    _create_user_with_membership(
        session_factory,
        user_id="unrelated-user",
        email="unrelated@example.com",
        session_token="ogns_unrelated_session_token",
    )

    _clear_auth(client)
    assert (
        client.post(
            "/api/v1/auth/password-reset/request",
            json={"email": "owner@example.com"},
        ).status_code
        == 202
    )
    with session_factory() as session:
        token = session.scalar(
            select(PasswordResetToken).where(PasswordResetToken.user_id == owner_id)
        )
        raw_token = _derive("password_reset", token.id)

    _use_bearer(client, other_org_token)
    assert client.get("/api/v1/auth/me").status_code == 200
    _use_bearer(client, "ogns_unrelated_session_token")
    assert client.get("/api/v1/auth/me").status_code == 200

    weak = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": raw_token, "password": "too-short"},
    )
    assert weak.status_code == 422
    too_long = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": raw_token, "password": "a" * 129},
    )
    assert too_long.status_code == 422

    _clear_auth(client)
    confirmed = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": raw_token, "password": NEW_PASSWORD},
    )
    assert confirmed.status_code == 200
    assert confirmed.json() == {
        "detail": "Password reset completed. Sign in with your new password."
    }
    assert "token" not in confirmed.json()

    replay = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": raw_token, "password": NEW_PASSWORD},
    )
    assert replay.status_code == 400
    assert replay.json()["detail"] == "Password reset token is invalid, expired or already used"

    for revoked_token in (owner_token, second_token, other_org_token):
        _use_bearer(client, revoked_token)
        assert client.get("/api/v1/auth/me").status_code == 401
    _use_bearer(client, "ogns_unrelated_session_token")
    assert client.get("/api/v1/auth/me").status_code == 200

    _clear_auth(client)
    old_login = client.post(
        "/api/v1/auth/login",
        json={"organization_slug": "default", "email": "owner@example.com", "password": PASSWORD},
    )
    assert old_login.status_code == 401
    new_login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "default",
            "email": "owner@example.com",
            "password": NEW_PASSWORD,
        },
    )
    assert new_login.status_code == 200
    fresh_token = new_login.json()["token"]

    with session_factory() as session:
        user = session.get(User, owner_id)
        assert user.password_hash != NEW_PASSWORD
        assert user.password_hash.startswith("$argon2id$")
        assert password_hasher.verify(user.password_hash, NEW_PASSWORD)
        active_owner_sessions = session.scalar(
            select(func.count(UserSession.id)).where(
                UserSession.user_id == owner_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
            )
        )
        assert active_owner_sessions == 1
        assert fresh_token != owner_token
        memberships = set(
            session.scalars(
                select(OrganizationMembership.organization_id).where(
                    OrganizationMembership.user_id == owner_id
                )
            )
        )
        assert memberships == {"test-default-organization", "second-organization"}
        completed = list(
            session.scalars(
                select(AuditEvent).where(AuditEvent.action == "identity.password_reset_completed")
            )
        )
        assert {event.organization_id for event in completed} == {
            "test-default-organization",
            "second-organization",
        }
        for event in completed:
            assert NEW_PASSWORD not in str(event.details)
            assert raw_token not in str(event.details)
        assert (
            session.scalar(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.action == "identity.password_reset_completed",
                    AuditEvent.organization_id == "test-default-organization",
                )
            )
            == 1
        )


def test_password_reset_token_email_change_expiry_and_replacement(
    client, session_factory, monkeypatch
):
    _configure_email(monkeypatch)
    owner = _bootstrap(client)
    owner_id = owner["user"]["id"]
    _verify_user(client, session_factory, owner["token"])
    _clear_auth(client)

    assert (
        client.post(
            "/api/v1/auth/password-reset/request",
            json={"email": "owner@example.com"},
        ).status_code
        == 202
    )
    with session_factory() as session:
        first = session.scalar(
            select(PasswordResetToken).where(PasswordResetToken.user_id == owner_id)
        )
        first_raw = _derive("password_reset", first.id)
        first_delivery = session.scalar(
            select(IdentityEmailDelivery).where(IdentityEmailDelivery.token_id == first.id)
        )
        first_id = first.id
        first_delivery_id = first_delivery.id

    assert (
        client.post(
            "/api/v1/auth/password-reset/request",
            json={"email": "owner@example.com"},
        ).status_code
        == 202
    )
    with session_factory() as session:
        old = session.get(PasswordResetToken, first_id)
        assert old.revoked_at is not None
        assert session.get(IdentityEmailDelivery, first_delivery_id).status == "cancelled"
        active = session.scalar(
            select(PasswordResetToken).where(
                PasswordResetToken.user_id == owner_id,
                PasswordResetToken.revoked_at.is_(None),
            )
        )
        second_raw = _derive("password_reset", active.id)
        active.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    assert (
        client.post(
            "/api/v1/auth/password-reset/confirm",
            json={"token": first_raw, "password": NEW_PASSWORD},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/auth/password-reset/confirm",
            json={"token": second_raw, "password": NEW_PASSWORD},
        ).status_code
        == 400
    )

    assert (
        client.post(
            "/api/v1/auth/password-reset/request",
            json={"email": "owner@example.com"},
        ).status_code
        == 202
    )
    with session_factory() as session:
        active = session.scalar(
            select(PasswordResetToken).where(PasswordResetToken.revoked_at.is_(None))
        )
        raw_before_email_change = _derive("password_reset", active.id)
        user = session.get(User, owner_id)
        user.email = "moved@example.com"
        session.commit()
    assert (
        client.post(
            "/api/v1/auth/password-reset/confirm",
            json={"token": raw_before_email_change, "password": NEW_PASSWORD},
        ).status_code
        == 400
    )
    with session_factory() as session:
        user = session.get(User, owner_id)
        assert _password_matches(user.password_hash, PASSWORD)
        assert not _password_matches(user.password_hash, NEW_PASSWORD)
        assert (
            session.scalar(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.action == "identity.password_reset_completed"
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.action == "identity.password_reset_tokens_superseded"
                )
            )
            >= 1
        )


def test_password_reset_without_membership_creates_no_fake_tenant_association(
    client, session_factory, monkeypatch
):
    _configure_email(monkeypatch)
    now = datetime.now(UTC)
    with session_factory() as session:
        user = User(
            id="global-user",
            email="global@example.com",
            display_name="Global Account",
            password_hash=password_hasher.hash(PASSWORD),
            created_at=now,
            email_verified_at=now,
        )
        session.add(user)
        session.commit()
    _clear_auth(client)
    assert (
        client.post(
            "/api/v1/auth/password-reset/request",
            json={"email": "global@example.com"},
        ).status_code
        == 202
    )
    with session_factory() as session:
        token = session.scalar(
            select(PasswordResetToken).where(PasswordResetToken.user_id == "global-user")
        )
        raw_token = _derive("password_reset", token.id)
    confirmed = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": raw_token, "password": NEW_PASSWORD},
    )
    assert confirmed.status_code == 200
    with session_factory() as session:
        assert (
            session.scalar(
                select(func.count(OrganizationMembership.id)).where(
                    OrganizationMembership.user_id == "global-user"
                )
            )
            == 0
        )
        user = session.get(User, "global-user")
        assert password_hasher.verify(user.password_hash, NEW_PASSWORD)


def test_identity_email_delivery_is_branded_transactional_and_token_free(
    client, session_factory, monkeypatch, caplog
):
    _configure_email(monkeypatch)
    owner = _bootstrap(client)
    _use_bearer(client, owner["token"])
    assert client.post("/api/v1/auth/email-verification/request").status_code == 202

    with session_factory() as session:
        token = session.scalars(select(EmailVerificationToken)).first()
        raw_token = _derive("email_verification", token.id)
        delivery = session.scalars(select(IdentityEmailDelivery)).first()
        assert delivery.status == "queued"
        assert delivery.payload == {
            "expires_at": token.expires_at.replace(tzinfo=UTC).isoformat()
            if token.expires_at.tzinfo is None
            else token.expires_at.isoformat(),
            "expires_minutes": 30,
        }

    sent = []

    def fake_sender(recipient, subject, text_body, idempotency_key, timeout):
        sent.append((recipient, subject, text_body, idempotency_key, timeout))
        return 202

    caplog.set_level(logging.DEBUG)
    assert process_one_email_notification(session_factory, sender=fake_sender)
    assert len(sent) == 1
    recipient, subject, text_body, idempotency_key, timeout = sent[0]
    assert recipient == "owner@example.com"
    assert subject == "Verify your OGNIVAR Monitor email address"
    assert "OGNIVAR Monitor" in text_body
    assert "Forging reliable systems. Building with purpose." in text_body
    assert "https://app.example.test/actions/verify-email?token=" in text_body
    assert raw_token in text_body
    assert "expires" in text_body.lower()
    assert "did not request" in text_body.lower()
    assert idempotency_key.startswith(f"email_verification:{token.id}")
    assert timeout > 0
    assert raw_token not in caplog.text
    assert "owner@example.com" not in caplog.text

    with session_factory() as session:
        delivery = session.scalars(select(IdentityEmailDelivery)).first()
        assert delivery.status == "delivered"
        assert delivery.response_status_code == 202
        assert delivery.attempt_count == 1
        assert raw_token not in str(delivery.payload)
        assert "owner@example.com" not in str(delivery.payload)
        assert session.get(User, owner["user"]["id"]).email_verified_at is None

    _clear_auth(client)
    assert (
        client.post(
            "/api/v1/auth/email-verification/confirm",
            json={"token": raw_token},
        ).status_code
        == 200
    )


def test_password_reset_email_is_branded_independent_of_preferences(
    client, session_factory, monkeypatch, caplog
):
    _configure_email(monkeypatch)
    _create_user_with_membership(
        session_factory,
        user_id="reset-email-user",
        email="reset-email@example.com",
    )
    _clear_auth(client)
    assert (
        client.post(
            "/api/v1/auth/password-reset/request",
            json={"email": "reset-email@example.com"},
        ).status_code
        == 202
    )
    with session_factory() as session:
        token = session.scalars(select(PasswordResetToken)).first()
        raw_token = _derive("password_reset", token.id)
        assert (
            session.scalar(
                select(func.count(IdentityEmailDelivery.id)).where(
                    IdentityEmailDelivery.user_id == "reset-email-user"
                )
            )
            == 1
        )

    sent = []
    caplog.set_level(logging.DEBUG)
    assert process_one_email_notification(
        session_factory,
        sender=lambda recipient, subject, body, key, timeout: (
            sent.append((recipient, subject, body, key, timeout)) or 200
        ),
    )
    assert len(sent) == 1
    recipient, subject, body, _key, _timeout = sent[0]
    assert recipient == "reset-email@example.com"
    assert subject == "Reset your OGNIVAR Monitor password"
    assert "OGNIVAR Monitor" in body
    assert "Forging reliable systems. Building with purpose." in body
    assert "https://app.example.test/actions/reset-password?token=" in body
    assert raw_token in body
    assert "all active sessions" in body
    assert "did not request" in body.lower()
    assert raw_token not in caplog.text
    assert "reset-email@example.com" not in caplog.text


def test_failed_identity_delivery_is_bounded_and_does_not_invalidate_token(
    client, session_factory, monkeypatch
):
    _configure_email(monkeypatch)
    owner = _bootstrap(client)
    _use_bearer(client, owner["token"])
    assert client.post("/api/v1/auth/email-verification/request").status_code == 202
    with session_factory() as session:
        token = session.scalars(select(EmailVerificationToken)).first()
        raw_token = _derive("email_verification", token.id)

    def failing_sender(*_args):
        raise RuntimeError("simulated provider failure")

    assert process_one_email_notification(
        session_factory,
        sender=failing_sender,
        max_attempts=1,
    )
    with session_factory() as session:
        delivery = session.scalars(select(IdentityEmailDelivery)).first()
        assert delivery.status == "dead"
        assert delivery.attempt_count == 1
        assert delivery.last_error == "RuntimeError"
        assert raw_token not in str(delivery.last_error)
        assert delivery.status != "delivered"

    _clear_auth(client)
    assert (
        client.post(
            "/api/v1/auth/email-verification/confirm",
            json={"token": raw_token},
        ).status_code
        == 200
    )


def test_failed_delivery_does_not_prevent_replacement_request(client, session_factory, monkeypatch):
    _configure_email(monkeypatch)
    owner = _bootstrap(client)
    _use_bearer(client, owner["token"])
    assert client.post("/api/v1/auth/email-verification/request").status_code == 202
    with session_factory() as session:
        first = session.scalars(select(EmailVerificationToken)).first()
        first_id = first.id
        first_raw = _derive("email_verification", first.id)

    assert process_one_email_notification(
        session_factory,
        sender=lambda *args: 500,
    )
    with session_factory() as session:
        delivery = session.scalars(select(IdentityEmailDelivery)).first()
        assert delivery.status == "queued"
        assert delivery.attempt_count == 1
        assert delivery.last_error == "HTTP 500"

    assert client.post("/api/v1/auth/email-verification/request").status_code == 202
    with session_factory() as session:
        new_token = session.scalar(
            select(EmailVerificationToken).where(
                EmailVerificationToken.user_id == owner["user"]["id"],
                EmailVerificationToken.revoked_at.is_(None),
            )
        )
        assert new_token.id != first_id
        new_raw = _derive("email_verification", new_token.id)
        old_delivery = session.scalar(
            select(IdentityEmailDelivery).where(IdentityEmailDelivery.token_id == first_id)
        )
        assert old_delivery.status == "cancelled"

    sent = []
    assert process_one_email_notification(
        session_factory,
        sender=lambda recipient, subject, body, key, timeout: sent.append(body) or 202,
    )
    assert len(sent) == 1
    assert new_raw in sent[0]
    assert first_raw not in sent[0]

    _clear_auth(client)
    assert (
        client.post(
            "/api/v1/auth/email-verification/confirm",
            json={"token": first_raw},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/auth/email-verification/confirm",
            json={"token": new_raw},
        ).status_code
        == 200
    )


def test_identity_email_worker_does_not_appear_enabled_without_configuration(
    client, session_factory, monkeypatch
):
    _configure_email(monkeypatch, api_key=None, sender=None)
    owner = _bootstrap(client)
    _use_bearer(client, owner["token"])
    assert client.post("/api/v1/auth/email-verification/request").status_code == 202
    assert identity_email_delivery_configured() is False
    assert process_one_email_notification(session_factory, sender=lambda *args: 202) is False
    with session_factory() as session:
        delivery = session.scalars(select(IdentityEmailDelivery)).first()
        assert delivery.status == "queued"
        assert delivery.attempt_count == 0

    _configure_email(monkeypatch, base_url=None)
    monkeypatch.setenv("OGNIVAR_EMAIL_API_KEY", "configured-key")
    monkeypatch.setenv("OGNIVAR_EMAIL_FROM", "OGNIVAR Tests <notifications@example.test>")
    get_settings.cache_clear()
    assert identity_email_delivery_configured() is False
    assert process_one_email_notification(session_factory, sender=lambda *args: 202) is False
    with session_factory() as session:
        delivery = session.scalars(select(IdentityEmailDelivery)).first()
        assert delivery.status == "queued"


def test_public_action_base_url_is_validated(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", "http://app.example.test")
    get_settings.cache_clear()
    try:
        with pytest.raises(ValueError):
            get_settings()
        monkeypatch.setenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", "https://user:pass@app.example.test/x")
        get_settings.cache_clear()
        with pytest.raises(ValueError):
            get_settings()
        monkeypatch.setenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", "https://app.example.test/x?next=evil")
        get_settings.cache_clear()
        with pytest.raises(ValueError):
            get_settings()
        monkeypatch.setenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", "https://app.example.test/actions/")
        get_settings.cache_clear()
        assert get_settings().ognivar_public_action_base_url == "https://app.example.test/actions"
    finally:
        monkeypatch.delenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", raising=False)
        get_settings.cache_clear()


def test_identity_routes_rate_limited_with_hmac_buckets_and_fail_closed(
    client, session_factory, monkeypatch
):
    _configure_email(monkeypatch)
    owner = _bootstrap(client)
    _use_bearer(client, owner["token"])
    for _ in range(5):
        assert client.post("/api/v1/auth/email-verification/request").status_code == 202
    limited = client.post("/api/v1/auth/email-verification/request")
    assert limited.status_code == 429
    assert limited.headers["retry-after"]
    assert limited.json()["detail"] == "Too many requests. Try again later."

    _clear_auth(client)
    for _ in range(10):
        response = client.post(
            "/api/v1/auth/email-verification/confirm",
            json={"token": "ogev_invalid_invalid_invalid_invalid_invalid"},
        )
        assert response.status_code == 400
    confirm_limited = client.post(
        "/api/v1/auth/email-verification/confirm",
        json={"token": "ogev_invalid_invalid_invalid_invalid_invalid"},
    )
    assert confirm_limited.status_code == 429
    assert confirm_limited.headers["retry-after"]

    for _ in range(5):
        assert (
            client.post(
                "/api/v1/auth/password-reset/request",
                json={"email": "unknown@example.com"},
            ).status_code
            == 202
        )
    reset_limited = client.post(
        "/api/v1/auth/password-reset/request",
        json={"email": "unknown@example.com"},
    )
    assert reset_limited.status_code == 429
    assert reset_limited.headers["retry-after"]

    for _ in range(10):
        response = client.post(
            "/api/v1/auth/password-reset/confirm",
            json={
                "token": "ogpr_invalid_invalid_invalid_invalid_invalid",
                "password": NEW_PASSWORD,
            },
        )
        assert response.status_code == 400
    reset_confirm_limited = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={
            "token": "ogpr_invalid_invalid_invalid_invalid_invalid",
            "password": NEW_PASSWORD,
        },
    )
    assert reset_confirm_limited.status_code == 429
    assert reset_confirm_limited.headers["retry-after"]

    with session_factory() as session:
        bucket_keys = list(session.scalars(select(RateLimitBucket.bucket_key)))
        assert bucket_keys
        assert all(len(key) == 64 for key in bucket_keys)
        joined = " ".join(bucket_keys)
        assert "unknown@example.com" not in joined
        assert "ogev_invalid" not in joined
        assert "ogpr_invalid" not in joined

    def unavailable_session_factory():
        raise RuntimeError("database unavailable")

    client.app.state.rate_limit_session_factory = unavailable_session_factory
    unavailable = client.post(
        "/api/v1/auth/password-reset/request",
        json={"email": "someone@example.com"},
    )
    assert unavailable.status_code == 503
    assert unavailable.headers["retry-after"] == "5"


def test_password_reset_confirm_is_no_store_and_confirm_rate_limit_fail_closed(client, monkeypatch):
    _configure_email(monkeypatch)
    _clear_auth(client)

    def unavailable_session_factory():
        raise RuntimeError("database unavailable")

    client.app.state.rate_limit_session_factory = unavailable_session_factory
    response = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": "ogpr_invalid_invalid_invalid_invalid_invalid", "password": NEW_PASSWORD},
    )
    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
    assert response.headers["cache-control"] == "no-store"


def test_disabled_user_cannot_request_verification_and_unverified_login_unchanged(
    client, session_factory, monkeypatch
):
    _configure_email(monkeypatch)
    owner = _bootstrap(client)
    _use_bearer(client, owner["token"])
    now = datetime.now(UTC)
    with session_factory() as session:
        user = session.get(User, owner["user"]["id"])
        user.disabled_at = now
        session.commit()
    assert client.post("/api/v1/auth/email-verification/request").status_code == 401
    _clear_auth(client)
    login = client.post(
        "/api/v1/auth/login",
        json={"organization_slug": "default", "email": "owner@example.com", "password": PASSWORD},
    )
    assert login.status_code == 401
