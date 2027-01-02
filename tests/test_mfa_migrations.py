from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from alembic import command


def _migration_config() -> Config:
    repository_root = Path(__file__).resolve().parents[1]
    config = Config(str(repository_root / "alembic.ini"))
    config.set_main_option("script_location", str(repository_root / "alembic"))
    return config


def test_mfa_migration_preserves_existing_data_and_rolls_back_cleanly(tmp_path, monkeypatch):
    database_path = tmp_path / "mfa-migration.sqlite"
    database_url = f"sqlite:///{database_path}"
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", database_url)

    from app.config import get_settings

    get_settings.cache_clear()
    config = _migration_config()
    engine = None

    try:
        command.upgrade(config, "0020_identity_lifecycle_security")
        engine = create_engine(database_url)
        with engine.begin() as connection:
            organization_id = connection.execute(
                text("SELECT id FROM organizations WHERE slug = 'default'")
            ).scalar_one()
            connection.execute(
                text(
                    """
                    INSERT INTO users (
                        id, email, display_name, password_hash, created_at, disabled_at
                    ) VALUES (
                        'legacy-mfa-user', 'legacy-mfa@example.com', 'Legacy MFA User',
                        '$argon2id$legacy', '2026-12-23 00:00:00', NULL
                    )
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO organization_memberships (
                        id, organization_id, user_id, role, created_at, updated_at
                    ) VALUES (
                        'legacy-mfa-membership', :organization_id, 'legacy-mfa-user',
                        'owner', '2026-12-23 00:00:00', '2026-12-23 00:00:00'
                    )
                    """
                ),
                {"organization_id": organization_id},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO user_sessions (
                        id, user_id, organization_id, token_hash, created_at, expires_at
                    ) VALUES (
                        'legacy-mfa-session', 'legacy-mfa-user', :organization_id,
                        :token_hash, '2026-12-23 00:00:00', '2026-12-24 00:00:00'
                    )
                    """
                ),
                {"organization_id": organization_id, "token_hash": "1" * 64},
            )

        inspector = inspect(engine)
        assert not inspector.has_table("mfa_credentials")
        assert not inspector.has_table("mfa_recovery_codes")
        assert not inspector.has_table("mfa_login_challenges")

        command.upgrade(config, "head")
        inspector = inspect(engine)
        assert inspector.has_table("mfa_credentials")
        assert inspector.has_table("mfa_recovery_codes")
        assert inspector.has_table("mfa_login_challenges")
        assert {"avatar_data_url", "is_demo"} <= {
            column["name"] for column in inspector.get_columns("users")
        }

        assert {column["name"] for column in inspector.get_columns("mfa_credentials")} == {
            "id",
            "user_id",
            "secret_ciphertext",
            "created_at",
            "updated_at",
            "confirmed_at",
            "last_used_at",
            "last_used_totp_counter",
        }
        assert {column["name"] for column in inspector.get_columns("mfa_recovery_codes")} == {
            "id",
            "credential_id",
            "code_hash",
            "created_at",
            "consumed_at",
        }
        challenge_columns = {
            column["name"]: column for column in inspector.get_columns("mfa_login_challenges")
        }
        assert set(challenge_columns) == {
            "id",
            "user_id",
            "organization_id",
            "token_hash",
            "created_at",
            "expires_at",
            "consumed_at",
            "revoked_at",
            "attempt_count",
        }
        assert str(challenge_columns["attempt_count"]["default"]).strip("'") == "0"
        assert not challenge_columns["attempt_count"]["nullable"]

        credential_indexes = {
            index["name"]: index for index in inspector.get_indexes("mfa_credentials")
        }
        assert set(credential_indexes) == {
            "ux_mfa_credentials_user",
            "ix_mfa_credentials_pending_updated",
        }
        assert credential_indexes["ux_mfa_credentials_user"]["unique"] == 1
        assert credential_indexes["ux_mfa_credentials_user"]["column_names"] == ["user_id"]
        assert credential_indexes["ix_mfa_credentials_pending_updated"]["column_names"] == [
            "updated_at",
            "id",
        ]

        recovery_indexes = {
            index["name"]: index for index in inspector.get_indexes("mfa_recovery_codes")
        }
        assert set(recovery_indexes) == {
            "ix_mfa_recovery_codes_credential_consumed",
            "ux_mfa_recovery_codes_code_hash",
        }
        assert recovery_indexes["ux_mfa_recovery_codes_code_hash"]["unique"] == 1
        assert recovery_indexes["ux_mfa_recovery_codes_code_hash"]["column_names"] == ["code_hash"]
        assert recovery_indexes["ix_mfa_recovery_codes_credential_consumed"]["column_names"] == [
            "credential_id",
            "consumed_at",
        ]

        challenge_indexes = {
            index["name"]: index for index in inspector.get_indexes("mfa_login_challenges")
        }
        assert set(challenge_indexes) == {
            "ix_mfa_login_challenges_expires",
            "ix_mfa_login_challenges_user_expires",
            "ux_mfa_login_challenges_token_hash",
        }
        assert challenge_indexes["ux_mfa_login_challenges_token_hash"]["unique"] == 1
        assert challenge_indexes["ux_mfa_login_challenges_token_hash"]["column_names"] == [
            "token_hash"
        ]
        assert challenge_indexes["ix_mfa_login_challenges_user_expires"]["column_names"] == [
            "user_id",
            "expires_at",
        ]

        credential_foreign_keys = {
            (
                foreign_key["name"],
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                tuple(foreign_key["referred_columns"]),
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("mfa_credentials")
        }
        assert credential_foreign_keys == {
            ("fk_mfa_credentials_user", ("user_id",), "users", ("id",), "CASCADE")
        }
        recovery_foreign_keys = {
            (
                foreign_key["name"],
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                tuple(foreign_key["referred_columns"]),
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("mfa_recovery_codes")
        }
        assert recovery_foreign_keys == {
            (
                "fk_mfa_recovery_codes_credential",
                ("credential_id",),
                "mfa_credentials",
                ("id",),
                "CASCADE",
            )
        }
        challenge_foreign_keys = {
            (
                foreign_key["name"],
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                tuple(foreign_key["referred_columns"]),
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("mfa_login_challenges")
        }
        assert challenge_foreign_keys == {
            ("fk_mfa_login_challenges_user", ("user_id",), "users", ("id",), "CASCADE"),
            (
                "fk_mfa_login_challenges_organization",
                ("organization_id",),
                "organizations",
                ("id",),
                "CASCADE",
            ),
        }
        assert {
            constraint["name"] for constraint in inspector.get_check_constraints("mfa_credentials")
        } == {"ck_mfa_credentials_totp_counter_nonnegative"}
        assert {
            constraint["name"]
            for constraint in inspector.get_check_constraints("mfa_login_challenges")
        } == {"ck_mfa_login_challenges_attempt_count_nonnegative"}

        with engine.begin() as connection:
            assert tuple(
                connection.execute(
                    text(
                        "SELECT email, display_name, password_hash FROM users "
                        "WHERE id = 'legacy-mfa-user'"
                    )
                ).one()
            ) == ("legacy-mfa@example.com", "Legacy MFA User", "$argon2id$legacy")
            assert tuple(
                connection.execute(
                    text(
                        "SELECT organization_id, user_id, role FROM organization_memberships "
                        "WHERE id = 'legacy-mfa-membership'"
                    )
                ).one()
            ) == (organization_id, "legacy-mfa-user", "owner")
            assert tuple(
                connection.execute(
                    text(
                        "SELECT user_id, organization_id, token_hash, revoked_at "
                        "FROM user_sessions WHERE id = 'legacy-mfa-session'"
                    )
                ).one()
            ) == ("legacy-mfa-user", organization_id, "1" * 64, None)

            connection.execute(
                text(
                    """
                    INSERT INTO mfa_credentials (
                        id, user_id, secret_ciphertext, created_at, updated_at,
                        confirmed_at, last_used_at, last_used_totp_counter
                    ) VALUES (
                        'credential-one', 'legacy-mfa-user', 'mfa1:keyid:ciphertext',
                        '2026-12-23 00:00:00', '2026-12-23 00:00:00',
                        '2026-12-23 00:00:00', '2026-12-23 00:00:00', 123
                    )
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO mfa_recovery_codes (
                        id, credential_id, code_hash, created_at, consumed_at
                    ) VALUES (
                        'recovery-one', 'credential-one', :code_hash,
                        '2026-12-23 00:00:00', NULL
                    )
                    """
                ),
                {"code_hash": "a" * 64},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO mfa_login_challenges (
                        id, user_id, organization_id, token_hash, created_at,
                        expires_at, consumed_at, revoked_at, attempt_count
                    ) VALUES (
                        'challenge-one', 'legacy-mfa-user', :organization_id,
                        :token_hash, '2026-12-23 00:00:00', '2026-12-23 00:05:00',
                        NULL, NULL, 0
                    )
                    """
                ),
                {"organization_id": organization_id, "token_hash": "b" * 64},
            )

        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        """
                        INSERT INTO mfa_credentials (
                            id, user_id, secret_ciphertext, created_at, updated_at
                        ) VALUES (
                            'credential-duplicate', 'legacy-mfa-user', 'mfa1:keyid:other',
                            '2026-12-23 00:00:00', '2026-12-23 00:00:00'
                        )
                        """
                    )
                )

        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        """
                        INSERT INTO mfa_recovery_codes (
                            id, credential_id, code_hash, created_at
                        ) VALUES (
                            'recovery-duplicate', 'credential-one', :code_hash,
                            '2026-12-23 00:00:00'
                        )
                        """
                    ),
                    {"code_hash": "a" * 64},
                )

        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        """
                        INSERT INTO mfa_login_challenges (
                            id, user_id, organization_id, token_hash, created_at,
                            expires_at, attempt_count
                        ) VALUES (
                            'challenge-duplicate', 'legacy-mfa-user', :organization_id,
                            :token_hash, '2026-12-23 00:00:00', '2026-12-23 00:05:00', 0
                        )
                        """
                    ),
                    {"organization_id": organization_id, "token_hash": "b" * 64},
                )

        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "UPDATE mfa_credentials SET last_used_totp_counter = -1 "
                        "WHERE id = 'credential-one'"
                    )
                )

        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        """
                        INSERT INTO mfa_login_challenges (
                            id, user_id, organization_id, token_hash, created_at,
                            expires_at, attempt_count
                        ) VALUES (
                            'challenge-negative', 'legacy-mfa-user', :organization_id,
                            :token_hash, '2026-12-23 00:00:00', '2026-12-23 00:05:00', -1
                        )
                        """
                    ),
                    {"organization_id": organization_id, "token_hash": "c" * 64},
                )

        command.downgrade(config, "0020_identity_lifecycle_security")
        inspector = inspect(engine)
        assert not inspector.has_table("mfa_credentials")
        assert not inspector.has_table("mfa_recovery_codes")
        assert not inspector.has_table("mfa_login_challenges")
        with engine.connect() as connection:
            assert tuple(
                connection.execute(
                    text(
                        "SELECT email, display_name, password_hash FROM users "
                        "WHERE id = 'legacy-mfa-user'"
                    )
                ).one()
            ) == ("legacy-mfa@example.com", "Legacy MFA User", "$argon2id$legacy")
            assert tuple(
                connection.execute(
                    text(
                        "SELECT organization_id, user_id, role FROM organization_memberships "
                        "WHERE id = 'legacy-mfa-membership'"
                    )
                ).one()
            ) == (organization_id, "legacy-mfa-user", "owner")
            assert tuple(
                connection.execute(
                    text(
                        "SELECT user_id, organization_id, token_hash, revoked_at "
                        "FROM user_sessions WHERE id = 'legacy-mfa-session'"
                    )
                ).one()
            ) == ("legacy-mfa-user", organization_id, "1" * 64, None)

        command.upgrade(config, "head")
        inspector = inspect(engine)
        assert inspector.has_table("mfa_credentials")
        assert inspector.has_table("mfa_recovery_codes")
        assert inspector.has_table("mfa_login_challenges")
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM users WHERE id = 'legacy-mfa-user'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM organization_memberships "
                        "WHERE id = 'legacy-mfa-membership'"
                    )
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM user_sessions WHERE id = 'legacy-mfa-session'")
                ).scalar_one()
                == 1
            )
    finally:
        if engine is not None:
            engine.dispose()
        get_settings.cache_clear()


def test_mfa_migration_applies_to_fresh_database(tmp_path, monkeypatch):
    database_path = tmp_path / "fresh-mfa.sqlite"
    database_url = f"sqlite:///{database_path}"
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", database_url)

    from app.config import get_settings

    get_settings.cache_clear()
    config = _migration_config()
    engine = None

    try:
        command.upgrade(config, "head")
        engine = create_engine(database_url)
        inspector = inspect(engine)
        assert inspector.has_table("mfa_credentials")
        assert inspector.has_table("mfa_recovery_codes")
        assert inspector.has_table("mfa_login_challenges")
        assert "ux_mfa_credentials_user" in {
            index["name"] for index in inspector.get_indexes("mfa_credentials")
        }
        assert "ux_mfa_recovery_codes_code_hash" in {
            index["name"] for index in inspector.get_indexes("mfa_recovery_codes")
        }
        assert "ux_mfa_login_challenges_token_hash" in {
            index["name"] for index in inspector.get_indexes("mfa_login_challenges")
        }
        with engine.connect() as connection:
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0023_browser_onboarding"

        command.downgrade(config, "0020_identity_lifecycle_security")
        inspector = inspect(engine)
        assert not inspector.has_table("mfa_credentials")
        assert not inspector.has_table("mfa_recovery_codes")
        assert not inspector.has_table("mfa_login_challenges")
    finally:
        if engine is not None:
            engine.dispose()
        get_settings.cache_clear()


def test_mfa_lifecycle_maintenance_migration_upgrades_downgrades_and_realigns(
    tmp_path, monkeypatch
):
    database_path = tmp_path / "mfa-lifecycle-migration.sqlite"
    database_url = f"sqlite:///{database_path}"
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", database_url)

    from app.config import get_settings

    get_settings.cache_clear()
    config = _migration_config()
    engine = None

    try:
        command.upgrade(config, "0021_multi_factor_authentication")
        engine = create_engine(database_url)
        with engine.begin() as connection:
            organization_id = connection.execute(
                text("SELECT id FROM organizations WHERE slug = 'default'")
            ).scalar_one()
            connection.execute(
                text(
                    """
                    INSERT INTO users (
                        id, email, display_name, password_hash, created_at, disabled_at
                    ) VALUES (
                        'pending-migration-user', 'pending-migration@example.com',
                        'Pending Migration User', '$argon2id$legacy',
                        '2026-12-23 00:00:00', NULL
                    )
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO mfa_credentials (
                        id, user_id, secret_ciphertext, created_at, updated_at,
                        confirmed_at, last_used_at, last_used_totp_counter
                    ) VALUES (
                        'pending-migration-credential', 'pending-migration-user',
                        'mfa1:keyid:payload', '2026-12-23 00:00:00',
                        '2026-12-23 00:00:00', NULL, NULL, NULL
                    )
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO mfa_recovery_codes (
                        id, credential_id, code_hash, created_at, consumed_at
                    ) VALUES (
                        'pending-migration-recovery', 'pending-migration-credential',
                        :code_hash, '2026-12-23 00:00:00', NULL
                    )
                    """
                ),
                {"code_hash": "2" * 64},
            )
            assert organization_id

        command.upgrade(config, "0022_mfa_lifecycle_maintenance")
        inspector = inspect(engine)
        indexes = {index["name"]: index for index in inspector.get_indexes("mfa_credentials")}
        assert set(indexes) == {
            "ux_mfa_credentials_user",
            "ix_mfa_credentials_pending_updated",
        }
        assert indexes["ix_mfa_credentials_pending_updated"]["column_names"] == [
            "updated_at",
            "id",
        ]
        with engine.connect() as connection:
            index_sql = connection.execute(
                text(
                    "SELECT sql FROM sqlite_master "
                    "WHERE type = 'index' AND name = 'ix_mfa_credentials_pending_updated'"
                )
            ).scalar_one()
            assert "confirmed_at IS NULL" in index_sql
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM mfa_credentials "
                        "WHERE id = 'pending-migration-credential'"
                    )
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM mfa_recovery_codes "
                        "WHERE id = 'pending-migration-recovery'"
                    )
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0022_mfa_lifecycle_maintenance"
            )

        command.downgrade(config, "0021_multi_factor_authentication")
        inspector = inspect(engine)
        assert set(index["name"] for index in inspector.get_indexes("mfa_credentials")) == {
            "ux_mfa_credentials_user"
        }
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM mfa_credentials "
                        "WHERE id = 'pending-migration-credential'"
                    )
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0021_multi_factor_authentication"
            )

        command.upgrade(config, "head")
        inspector = inspect(engine)
        assert "ix_mfa_credentials_pending_updated" in {
            index["name"] for index in inspector.get_indexes("mfa_credentials")
        }
        with engine.connect() as connection:
            assert (
                connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0023_browser_onboarding"
            )
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM mfa_credentials "
                        "WHERE id = 'pending-migration-credential'"
                    )
                ).scalar_one()
                == 1
            )
    finally:
        if engine is not None:
            engine.dispose()
        get_settings.cache_clear()


def test_models_match_migration_head_indexes_for_mfa_tables():
    from app.models import MFACredential, MFALoginChallenge, MFARecoveryCode

    assert {index.name for index in MFACredential.__table__.indexes} == {
        "ux_mfa_credentials_user",
        "ix_mfa_credentials_pending_updated",
    }
    assert {index.name for index in MFARecoveryCode.__table__.indexes} == {
        "ix_mfa_recovery_codes_credential_consumed",
        "ux_mfa_recovery_codes_code_hash",
    }
    assert {index.name for index in MFALoginChallenge.__table__.indexes} == {
        "ix_mfa_login_challenges_expires",
        "ix_mfa_login_challenges_user_expires",
        "ux_mfa_login_challenges_token_hash",
    }
