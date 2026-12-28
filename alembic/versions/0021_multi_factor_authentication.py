"""Add multi-factor authentication credentials, recovery codes and login challenges."""

import sqlalchemy as sa

from alembic import op

revision = "0021_multi_factor_authentication"
down_revision = "0020_identity_lifecycle_security"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "mfa_credentials",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("secret_ciphertext", sa.String(length=1024), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_totp_counter", sa.Integer(), nullable=True),
        sa.CheckConstraint(
            "last_used_totp_counter IS NULL OR last_used_totp_counter >= 0",
            name="ck_mfa_credentials_totp_counter_nonnegative",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_mfa_credentials_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ux_mfa_credentials_user", "mfa_credentials", ["user_id"], unique=True)

    op.create_table(
        "mfa_recovery_codes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("credential_id", sa.String(length=36), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["credential_id"],
            ["mfa_credentials.id"],
            name="fk_mfa_recovery_codes_credential",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ux_mfa_recovery_codes_code_hash",
        "mfa_recovery_codes",
        ["code_hash"],
        unique=True,
    )
    op.create_index(
        "ix_mfa_recovery_codes_credential_consumed",
        "mfa_recovery_codes",
        ["credential_id", "consumed_at"],
    )

    op.create_table(
        "mfa_login_challenges",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.CheckConstraint(
            "attempt_count >= 0",
            name="ck_mfa_login_challenges_attempt_count_nonnegative",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_mfa_login_challenges_user",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_mfa_login_challenges_organization",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ux_mfa_login_challenges_token_hash",
        "mfa_login_challenges",
        ["token_hash"],
        unique=True,
    )
    op.create_index(
        "ix_mfa_login_challenges_user_expires",
        "mfa_login_challenges",
        ["user_id", "expires_at"],
    )
    op.create_index(
        "ix_mfa_login_challenges_expires",
        "mfa_login_challenges",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_mfa_login_challenges_expires", table_name="mfa_login_challenges")
    op.drop_index(
        "ix_mfa_login_challenges_user_expires",
        table_name="mfa_login_challenges",
    )
    op.drop_index("ux_mfa_login_challenges_token_hash", table_name="mfa_login_challenges")
    op.drop_table("mfa_login_challenges")

    op.drop_index(
        "ix_mfa_recovery_codes_credential_consumed",
        table_name="mfa_recovery_codes",
    )
    op.drop_index("ux_mfa_recovery_codes_code_hash", table_name="mfa_recovery_codes")
    op.drop_table("mfa_recovery_codes")

    op.drop_index("ux_mfa_credentials_user", table_name="mfa_credentials")
    op.drop_table("mfa_credentials")
