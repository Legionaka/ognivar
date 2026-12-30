"""Tests for the machine-readable environment inventory and sanitized CLI."""

from __future__ import annotations

import json

import pytest

from app import environment_inventory as inventory


def test_inventory_items_are_unique_and_complete():
    names = [item.name for item in inventory.INVENTORY]
    assert len(names) == len(set(names))
    assert "APP_ENV" in names
    assert "DATABASE_URL" in names
    assert "DATABASE_URL_UNPOOLED" in names
    assert "OGNIVAR_MFA_ENCRYPTION_KEY" in names
    assert "OGNIVAR_BACKUP_ENCRYPTION_KEY" in names
    assert "POSTGRES_PASSWORD" in names
    for item in inventory.INVENTORY:
        assert item.roles
        assert set(item.roles).issubset(set(inventory.ALL_ROLES))
        if item.secret:
            assert item.secret_classification != "none"
            assert item.displayable is False
        else:
            assert item.secret_classification == "none"
        assert item.category


def test_inventory_payload_filters_role_and_environment():
    api_items = inventory.inventory_items(role="api", environment="production")
    api_names = {item.name for item in api_items}
    assert "DATABASE_URL" in api_names
    assert "OGNIVAR_MFA_ENCRYPTION_KEY" in api_names
    migration_names = {
        item.name for item in inventory.inventory_items(role="migration", environment="production")
    }
    assert "OGNIVAR_MFA_ENCRYPTION_KEY" not in migration_names
    assert "DATABASE_URL_UNPOOLED" in migration_names
    backup_names = {
        item.name for item in inventory.inventory_items(role="backup", environment="production")
    }
    assert "OGNIVAR_BACKUP_ENCRYPTION_KEY" in backup_names
    assert "OGNIVAR_BACKUP_S3_SECRET_KEY" in backup_names
    payload = inventory.build_inventory_payload(
        role="api",
        environment="production",
        environ={"APP_ENV": "production", "UNRELATED": "x", "OGNIVAR_UNKNOWN": "y"},
    )
    assert payload["schema_version"] == inventory.INVENTORY_SCHEMA_VERSION
    assert payload["item_count"] == len(payload["items"])
    assert payload["unknown_environment_names"] == ["OGNIVAR_UNKNOWN"]
    assert all("configured" in entry for entry in payload["items"])
    assert "values" not in payload
    serialized = json.dumps(payload, sort_keys=True)
    assert "UNRELATED" not in serialized or "unknown_environment_names" in serialized


def test_inventory_never_reports_secret_values():
    synthetic_secret = "synthetic-SECRET-value-that-must-not-leak-1234567890"
    environ = {
        "APP_ENV": "production",
        "DATABASE_URL": (
            f"postgresql+psycopg://api:{synthetic_secret}@db.internal.example:5432/ognivar"
            "?sslmode=verify-full"
        ),
        "OGNIVAR_MFA_ENCRYPTION_KEY": synthetic_secret,
        "OGNIVAR_BACKUP_ENCRYPTION_KEY": synthetic_secret,
    }
    payload = inventory.build_inventory_payload(
        role="api", environment="production", environ=environ
    )
    serialized = json.dumps(payload, sort_keys=True)
    assert synthetic_secret not in serialized
    assert "db.internal.example" not in serialized
    database = next(entry for entry in payload["items"] if entry["name"] == "DATABASE_URL")
    assert database["configured"] is True
    assert database["secret"] is True
    assert database["displayable"] is False
    missing = inventory.missing_configuration_report(
        role="api", environment="production", environ=environ
    )
    missing_serialized = json.dumps(missing, sort_keys=True)
    assert synthetic_secret not in missing_serialized
    assert "db.internal.example" not in missing_serialized


def test_missing_report_lists_names_for_invalid_configuration():
    report = inventory.missing_configuration_report(
        role="api",
        environment="production",
        environ={"APP_ENV": "production", "DATABASE_URL": "sqlite:///./local.db"},
    )
    assert report["valid"] is False
    names = {entry["name"] for entry in report["missing_required"]}
    assert "DATABASE_URL" in names
    assert "APP_ENV" not in names
    assert all(
        entry["reason"] in {"validation_error", "not_configured"}
        for entry in report["missing_required"]
    )
    assert "local.db" not in json.dumps(report)


def test_inventory_cli_json_and_missing_exit_codes(monkeypatch, capsys):
    monkeypatch.setenv("APP_ENV", "development")
    code = inventory.main(["--role", "api", "--environment", "development", "--json"])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["role"] == "api"
    assert payload["environment"] == "development"

    monkeypatch.setenv("APP_ENV", "production")
    code = inventory.main(["--role", "api", "--environment", "production", "--missing", "--json"])
    captured = capsys.readouterr()
    assert code == 1
    missing = json.loads(captured.out)
    assert missing["valid"] is False

    with pytest.raises(SystemExit) as exc_info:
        inventory.main(["--role", "not-a-role"])
    assert exc_info.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_inventory_cli_human_output():
    code = inventory.main(["--role", "api", "--environment", "production"])
    assert code == 0
