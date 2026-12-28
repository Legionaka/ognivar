import hashlib

from sqlalchemy import select

from app.models import (
    AuditEvent,
    OrganizationInvitation,
    User,
    UserSession,
)


def _bootstrap_owner(client, email="owner@example.com", organization_slug="default"):
    return client.post(
        "/api/v1/auth/bootstrap-owner",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={
            "organization_slug": organization_slug,
            "email": email,
            "display_name": "Organisation Owner",
            "password": "a-secure-test-passphrase",
        },
    )


def _use_session(client, token):
    client.headers.pop("X-API-Key", None)
    client.headers["Authorization"] = f"Bearer {token}"


def test_bootstrap_owner_hashes_password_and_session_token(client, session_factory):
    response = _bootstrap_owner(client)
    assert response.status_code == 201
    payload = response.json()
    token = payload["token"]
    assert token.startswith("ogns_")
    assert payload["role"] == "owner"
    assert payload["organization"]["slug"] == "default"

    with session_factory() as session:
        user = session.scalar(select(User).where(User.email == "owner@example.com"))
        session_record = session.scalar(select(UserSession).where(UserSession.user_id == user.id))
        assert user.password_hash != "a-secure-test-passphrase"
        assert user.password_hash.startswith("$argon2id$")
        assert session_record.token_hash == hashlib.sha256(token.encode("utf-8")).hexdigest()
        assert token not in session_record.token_hash

    assert _bootstrap_owner(client).status_code == 409


def test_login_session_can_manage_services_and_logout_revokes_it(client, session_factory):
    created = _bootstrap_owner(client)
    assert created.status_code == 201
    token = created.json()["token"]

    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "default",
            "email": "OWNER@example.com",
            "password": "a-secure-test-passphrase",
        },
    )
    assert login.status_code == 200
    login_token = login.json()["token"]
    assert login_token != token

    _use_session(client, login_token)
    identity = client.get("/api/v1/auth/me")
    assert identity.status_code == 200
    assert identity.json()["role"] == "owner"
    created_service = client.post(
        "/api/v1/services",
        json={"name": "Session service", "url": "https://example.com/health"},
    )
    assert created_service.status_code == 201
    assert client.get("/api/v1/api-keys").status_code == 200

    logout = client.post("/api/v1/auth/logout")
    assert logout.status_code == 204
    assert client.get("/api/v1/auth/me").status_code == 401


def test_viewer_invitation_acceptance_enforces_read_only_permissions(client, session_factory):
    owner = _bootstrap_owner(client)
    assert owner.status_code == 201
    _use_session(client, owner.json()["token"])

    issued = client.post(
        "/api/v1/invitations",
        json={"email": "viewer@example.com", "role": "viewer"},
    )
    assert issued.status_code == 201
    invitation = issued.json()

    listed = client.get("/api/v1/invitations")
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert "token" not in listed.json()[0]

    with session_factory() as session:
        stored = session.get(OrganizationInvitation, invitation["id"])
        assert stored.token_hash == hashlib.sha256(invitation["token"].encode("utf-8")).hexdigest()
        assert invitation["token"] not in stored.token_hash

    accepted = client.post(
        "/api/v1/invitations/accept",
        json={
            "token": invitation["token"],
            "display_name": "Read Only",
            "password": "another-secure-passphrase",
        },
    )
    assert accepted.status_code == 201
    assert accepted.json()["role"] == "viewer"

    viewer_token = accepted.json()["token"]
    _use_session(client, viewer_token)
    assert client.get("/api/v1/services").status_code == 200
    assert (
        client.post(
            "/api/v1/services",
            json={"name": "Not allowed", "url": "https://example.org"},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/members").status_code == 403
    assert client.get("/api/v1/api-keys").status_code == 403

    replay = client.post(
        "/api/v1/invitations/accept",
        json={
            "token": invitation["token"],
            "password": "another-secure-passphrase",
        },
    )
    assert replay.status_code == 400


def test_owner_can_change_member_role_and_last_owner_is_protected(client, session_factory):
    owner = _bootstrap_owner(client)
    assert owner.status_code == 201
    _use_session(client, owner.json()["token"])

    # An invitation creates the second user and their membership.
    invitation = client.post(
        "/api/v1/invitations",
        json={"email": "member@example.com", "role": "member"},
    ).json()
    accepted = client.post(
        "/api/v1/invitations/accept",
        json={
            "token": invitation["token"],
            "display_name": "Team Member",
            "password": "member-secure-passphrase",
        },
    )
    assert accepted.status_code == 201
    user_membership = next(
        item
        for item in client.get("/api/v1/members").json()
        if item["user"]["email"] == "member@example.com"
    )

    changed = client.patch(
        f"/api/v1/members/{user_membership['id']}",
        json={"role": "viewer"},
    )
    assert changed.status_code == 200
    assert changed.json()["role"] == "viewer"

    owner_membership = next(
        item
        for item in client.get("/api/v1/members").json()
        if item["user"]["email"] == "owner@example.com"
    )
    assert (
        client.patch(
            f"/api/v1/members/{owner_membership['id']}",
            json={"role": "admin"},
        ).status_code
        == 409
    )
    assert client.delete(f"/api/v1/members/{owner_membership['id']}").status_code == 409

    audit = client.get("/api/v1/audit-events")
    assert audit.status_code == 200
    assert any(item["action"] == "membership.role_changed" for item in audit.json())
    with session_factory() as session:
        assert session.scalar(select(AuditEvent.id).limit(1)) is not None


def test_removed_member_session_is_revoked_and_admin_cannot_manage_owner(client):
    owner = _bootstrap_owner(client)
    assert owner.status_code == 201
    _use_session(client, owner.json()["token"])

    invitation = client.post(
        "/api/v1/invitations",
        json={"email": "admin@example.com", "role": "admin"},
    )
    assert invitation.status_code == 201
    accepted = client.post(
        "/api/v1/invitations/accept",
        json={
            "token": invitation.json()["token"],
            "display_name": "Team Admin",
            "password": "admin-secure-passphrase",
        },
    )
    assert accepted.status_code == 201
    admin_token = accepted.json()["token"]

    _use_session(client, admin_token)
    members = client.get("/api/v1/members")
    assert members.status_code == 200
    owner_membership = next(
        item for item in members.json() if item["user"]["email"] == "owner@example.com"
    )
    assert (
        client.patch(
            f"/api/v1/members/{owner_membership['id']}",
            json={"role": "viewer"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/invitations",
            json={"email": "another-admin@example.com", "role": "admin"},
        ).status_code
        == 403
    )

    admin_membership = next(
        item for item in members.json() if item["user"]["email"] == "admin@example.com"
    )
    _use_session(client, owner.json()["token"])
    removed = client.delete(f"/api/v1/members/{admin_membership['id']}")
    assert removed.status_code == 204
    _use_session(client, admin_token)
    assert client.get("/api/v1/auth/me").status_code == 401


def test_user_sessions_are_bound_to_one_organisation(client):
    owner = _bootstrap_owner(client)
    assert owner.status_code == 201
    _use_session(client, owner.json()["token"])
    service = client.post(
        "/api/v1/services",
        json={"name": "Default tenant service", "url": "https://example.com"},
    ).json()

    created_org = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Second Tenant", "slug": "second-tenant"},
    )
    assert created_org.status_code == 201
    second_owner = _bootstrap_owner(
        client,
        email="second-owner@example.com",
        organization_slug="second-tenant",
    )
    assert second_owner.status_code == 201

    _use_session(client, second_owner.json()["token"])
    assert client.get("/api/v1/services").json() == []
    assert client.get(f"/api/v1/services/{service['id']}").status_code == 404


def test_production_disables_bootstrap_routes_by_default(client, monkeypatch, session_factory):
    from app.config import get_settings

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("OGNIVAR_BOOTSTRAP_ENABLED", raising=False)
    get_settings.cache_clear()
    try:
        headers = {"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"}
        owner = client.post(
            "/api/v1/auth/bootstrap-owner",
            headers=headers,
            json={
                "organization_slug": "default",
                "email": "blocked@example.com",
                "display_name": "Blocked Owner",
                "password": "a-secure-test-passphrase",
            },
        )
        organization = client.post(
            "/api/v1/organizations",
            headers=headers,
            json={"name": "Blocked Tenant", "slug": "blocked-tenant"},
        )
        default_key = client.post(
            "/api/v1/bootstrap/default-key",
            headers=headers,
        )

        assert owner.status_code == 403
        assert organization.status_code == 403
        assert default_key.status_code == 403
        assert owner.json()["detail"] == "Bootstrap provisioning is disabled"
        with session_factory() as session:
            assert session.scalar(select(User).where(User.email == "blocked@example.com")) is None
    finally:
        get_settings.cache_clear()


def test_production_bootstrap_can_be_explicitly_enabled_for_controlled_provisioning(
    client, monkeypatch
):
    from app.config import get_settings

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_ENABLED", "true")
    get_settings.cache_clear()
    try:
        response = _bootstrap_owner(client, email="temporary-owner@example.com")
        assert response.status_code == 201
    finally:
        get_settings.cache_clear()


def test_bootstrap_enabled_rejects_invalid_boolean_configuration(monkeypatch):
    import pytest

    from app.config import get_settings

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_ENABLED", "sometimes")
    get_settings.cache_clear()
    try:
        with pytest.raises(ValueError, match="OGNIVAR_BOOTSTRAP_ENABLED must be a boolean"):
            get_settings()
    finally:
        get_settings.cache_clear()



def test_login_uses_dummy_argon_verification_for_unknown_accounts(client, monkeypatch):
    created = _bootstrap_owner(client)
    assert created.status_code == 201

    import app.identity as identity

    verified_hashes = []

    def record_verification(password_hash, _password):
        verified_hashes.append(password_hash)
        return False

    monkeypatch.setattr(identity, "_verify_password", record_verification)

    unknown = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "default",
            "email": "not-present@example.com",
            "password": "incorrect-password",
        },
    )
    known = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "default",
            "email": "owner@example.com",
            "password": "incorrect-password",
        },
    )

    assert unknown.status_code == known.status_code == 401
    assert len(verified_hashes) == 2
    assert verified_hashes[0] == identity.DUMMY_PASSWORD_HASH
    assert verified_hashes[1] != identity.DUMMY_PASSWORD_HASH


def test_login_is_throttled_per_account_even_when_ip_limiter_is_bypassed(client, monkeypatch):
    created = _bootstrap_owner(client)
    assert created.status_code == 201

    # Isolate the account bucket in this test; source-address throttling is
    # independently covered by tests/test_rate_limiting.py.
    monkeypatch.setattr("app.api.get_rate_limit_policy", lambda *_args: None)
    payload = {
        "organization_slug": "default",
        "email": "owner@example.com",
        "password": "incorrect-password",
    }
    responses = [client.post("/api/v1/auth/login", json=payload) for _ in range(8)]
    blocked = client.post("/api/v1/auth/login", json=payload)

    assert all(response.status_code == 401 for response in responses)
    assert blocked.status_code == 429
    assert blocked.headers["retry-after"]
