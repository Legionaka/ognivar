# Operational acceptance evidence inventory

Milestone 8.4 introduces a read-only inventory validator. It does not contact production,
perform backups, send alerts, restore databases, verify the referenced artifacts, or grant
acceptance. Operators must independently inspect evidence in an approved restricted system.

## Required categories

- off_host_backup: encrypted off-host storage, retention and access verified.
- backup_integrity: successful backup and integrity verification for the target.
- isolated_restore: authorized isolated restore, measured RPO/RTO and reconciliation.
- alert_delivery: external alert delivery and acknowledgement.

Use the exact deployed Git revision, timezone-aware observation timestamps and sanitized
restricted-system reference IDs (no URLs, credentials, customer data or raw logs).
Production evidence expires after 72 hours. Local rehearsals never count as production.
The tool checks evidence structure and freshness only; it does not authenticate the
operator or verify that the referenced evidence exists. Use the existing launch readiness
gate and explicit authorized operator approval for final acceptance.

Example input (synthetic, not production evidence):

```json
{
  "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "checks": {
    "off_host_backup": {"status": "NOT_VERIFIED", "scope": "not_verified", "reference": null, "observed_at": null},
    "backup_integrity": {"status": "NOT_VERIFIED", "scope": "not_verified", "reference": null, "observed_at": null},
    "isolated_restore": {"status": "NOT_VERIFIED", "scope": "not_verified", "reference": null, "observed_at": null},
    "alert_delivery": {"status": "NOT_VERIFIED", "scope": "not_verified", "reference": null, "observed_at": null}
  }
}
```

Run locally against an approved sanitized file:

```bash
uv run python -m app.operational_evidence --evidence evidence.json
```

Exit 0 means structurally complete evidence pending review, 1 means blocked, 3 means
not verified, and 2 means invalid input. Never treat exit 0 as production acceptance.
Do not commit actual production evidence. Follow production-backups.md and
production-acceptance-checklist.md for operational procedures and final gate.
