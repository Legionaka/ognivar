"""Add identity verification, password recovery and identity email outbox."""

import sqlalchemy as sa

from alembic import op

revision = "0020_identity_lifecycle_security"
down_revision = "0019_incident_communications"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True)
        )

    op.create_table(
        "email_verification_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_email_verification_tokens_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ux_email_verification_tokens_token_hash",
        "email_verification_tokens",
        ["token_hash"],
        unique=True,
    )
    op.create_index(
        "ix_email_verification_tokens_user_expires",
        "email_verification_tokens",
        ["user_id", "expires_at"],
    )
    op.create_index(
        "ix_email_verification_tokens_expires",
        "email_verification_tokens",
        ["expires_at"],
    )
    op.create_index(
        "uq_email_verification_tokens_outstanding_user",
        "email_verification_tokens",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("consumed_at IS NULL AND revoked_at IS NULL"),
        sqlite_where=sa.text("consumed_at IS NULL AND revoked_at IS NULL"),
    )

    op.create_table(
        "password_reset_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_password_reset_tokens_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ux_password_reset_tokens_token_hash",
        "password_reset_tokens",
        ["token_hash"],
        unique=True,
    )
    op.create_index(
        "ix_password_reset_tokens_user_expires",
        "password_reset_tokens",
        ["user_id", "expires_at"],
    )
    op.create_index(
        "ix_password_reset_tokens_expires",
        "password_reset_tokens",
        ["expires_at"],
    )
    op.create_index(
        "uq_password_reset_tokens_outstanding_user",
        "password_reset_tokens",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("consumed_at IS NULL AND revoked_at IS NULL"),
        sqlite_where=sa.text("consumed_at IS NULL AND revoked_at IS NULL"),
    )

    op.create_table(
        "identity_email_deliveries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("event_type", sa.String(length=40), nullable=False),
        sa.Column("token_id", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=180), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("response_status_code", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.String(length=120), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'delivering', 'delivered', 'dead', 'cancelled')",
            name="ck_identity_email_deliveries_status",
        ),
        sa.CheckConstraint(
            "attempt_count >= 0",
            name="ck_identity_email_deliveries_attempt_count",
        ),
        sa.CheckConstraint(
            "event_type IN ('email_verification', 'password_reset')",
            name="ck_identity_email_deliveries_event_type",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_identity_email_deliveries_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "user_id",
            "idempotency_key",
            name="uq_identity_email_deliveries_user_idempotency",
        ),
    )
    op.create_index(
        "ix_identity_email_deliveries_claim",
        "identity_email_deliveries",
        ["status", "available_at", "created_at"],
    )
    op.create_index(
        "ix_identity_email_deliveries_user_created",
        "identity_email_deliveries",
        ["user_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_identity_email_deliveries_user_created",
        table_name="identity_email_deliveries",
    )
    op.drop_index(
        "ix_identity_email_deliveries_claim",
        table_name="identity_email_deliveries",
    )
    op.drop_table("identity_email_deliveries")

    op.drop_index(
        "uq_password_reset_tokens_outstanding_user",
        table_name="password_reset_tokens",
    )
    op.drop_index("ix_password_reset_tokens_expires", table_name="password_reset_tokens")
    op.drop_index(
        "ix_password_reset_tokens_user_expires",
        table_name="password_reset_tokens",
    )
    op.drop_index("ux_password_reset_tokens_token_hash", table_name="password_reset_tokens")
    op.drop_table("password_reset_tokens")

    op.drop_index(
        "uq_email_verification_tokens_outstanding_user",
        table_name="email_verification_tokens",
    )
    op.drop_index("ix_email_verification_tokens_expires", table_name="email_verification_tokens")
    op.drop_index(
        "ix_email_verification_tokens_user_expires",
        table_name="email_verification_tokens",
    )
    op.drop_index("ux_email_verification_tokens_token_hash", table_name="email_verification_tokens")
    op.drop_table("email_verification_tokens")

    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("email_verified_at")
