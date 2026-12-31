# Production acceptance checklist

**Status:** Acceptance model and conservative gate only. Completing repository checks or local rehearsals does not make OGNIVAR production-ready. Production acceptance requires authorized target-environment evidence and explicit external operator acceptance; the gate never emits `PRODUCTION_READY` and never grants acceptance automatically.

Use this checklist with [controlled launch](controlled-launch.md), [release evidence](release-evidence.md), [release acceptance checklist](release-acceptance-checklist.md) (legacy classification detail) and [production readiness](../production-readiness.md).

## Launch readiness gate decisions

`python -m app.launch_readiness` evaluates a machine/human evidence file over 15 categories and returns one of:

| Decision | Exit | Meaning |
|---|---|---|
| `BLOCKED` | `1` | Mandatory category FAIL, stale or release-mismatched evidence, invalid schema, unknown scope or insufficient verification; do not launch. |
| `READY_FOR_REHEARSAL` | `10` | No mandatory failures and enough local/partial evidence to plan rehearsal, but production/external evidence is missing or local rehearsal scope was downgraded. |
| `READY_FOR_OPERATOR_REVIEW` | `20` | No blocking failures; warnings or incomplete/non-PASS categories require operator judgment; warnings are not promoted to PASS. |
| `PRODUCTION_ACCEPTANCE_PENDING` | `30` | All 15 categories verified with production-scope evidence, current within max age (default 72h) and matching expected release; still requires separate explicit operator acceptance (`production_ready=false`, `production_acceptance_granted=false`). |

Allowed evidence statuses are `PASS`, `FAIL`, `WARN`, `NOT_VERIFIED`, `NOT_APPLICABLE`; unknown/missing statuses become `NOT_VERIFIED`. `PRODUCTION_READY` is never emitted. Local rehearsal scopes (`local_rehearsal`, `rehearsal`, `local_staging`, etc.) are downgraded to `NOT_VERIFIED` for production-evidence purposes and cannot satisfy production acceptance. Evidence must match the expected release (`app_version`, `git_revision`, `release_id`) globally and per category; stale evidence or release mismatch blocks. Operator approval is a separate category requiring `approved_by`, `approved_at` and `approval_reference`; top-level `operator_approved` flags do not replace evidence metadata.

## Operational evidence inventory

Use [operational acceptance evidence inventory](operational-acceptance-evidence.md) to validate sanitized backup, recovery and alert evidence before operator review. It does not replace this gate or grant acceptance.

## Evidence template

```bash
uv run python -m app.launch_readiness --template --environment production --role api --json > evidence.json
```

Fill each category with sanitized `status`, matching `evidence_scope` (`production` or approved `ci`/`external`/`operator`; local rehearsal only for rehearsal scope), `reference` (safe artifact path/ID, never a secret-bearing URL), `observed_at` timestamp and optional release/approval metadata. Never include credentials, database URLs, tokens, keys, customer data or raw logs. Evaluate with expected release identity:

```bash
uv run python -m app.launch_readiness --evidence evidence.json --environment production --role api \
  --expected-version <v> --expected-revision <sha> --expected-release-id <id> --json
```

## 15 evidence categories

- [ ] **source_ci** (`Source and CI verification`): green CI on exact commit; Ruff/format; full unit and PostgreSQL-gated suite; migration head check; backup/deployment/smoke/release tests; no weakened checks.
- [ ] **configuration** (`Runtime configuration`): role-aware production/staging validation; environment separation; sanitized summary/evidence; fail-closed checks verified.
- [ ] **secrets** (`Secret injection contract`): approved external injection per role; no placeholders; key separation; rotation/backup decryption procedures assigned; no secret leakage in reports/logs.
- [ ] **release_artifact** (`Release artifact and checksums`): immutable image digest from tested commit; truthful labels/build args; locked production dependencies; required tools; source/artifact checksums; published to GHCR with commit-SHA tag; SBOM (CycloneDX) generated from final image; vulnerability scan passes severity policy (no CRITICAL/HIGH); build provenance attestation generated and verifiable; release manifest generated and validated; registry scanning/provenance/retention documented.
- [ ] **database** (`Database configuration and connectivity`): PostgreSQL roles/TLS/CA trust; direct vs pooled URL separation; bounded timeouts/pool budgets; read-only connectivity validated in target; provider limits verified.
- [ ] **migration** (`Migration preflight and execution`): backup decision; expected current/target revisions; preflight; advisory-locked apply (if needed) or confirmed head unchanged; no multi-head/unknown; post-verify; head `0022_mfa_lifecycle_maintenance` unless a later approved migration exists.
- [ ] **runtime** (`Container runtime hardening and smoke`): non-root/read-only/tmpfs/no-new-privileges/cap drop/no Docker socket; health/readiness/status; expected release/environment; dependency/schema/auth boundary/metrics auth smoke; graceful shutdown.
- [ ] **network** (`Network and trust boundaries`): TLS ingress/forwarded-header overwrite; trusted proxy/metrics allowlists exact; no public worker/metrics; egress firewall; DNS/TLS; external network tests recorded. *(External—NOT VERIFIED until performed.)*
- [ ] **monitoring** (`Monitoring, metrics and alerts`): Prometheus scrapes API/worker with token auth; 4 groups/25 rules loaded; thresholds calibrated; routing/delivery/acknowledgement tested externally; sanitized labels/logs. *(External delivery/routing—NOT VERIFIED until performed.)*
- [ ] **backup** (`Backup readiness`): off-host encrypted storage; encryption key completeness/rotation; command availability; last-known successful encrypted backup; stale/failure alerts routed; S3/reachability validated live if used. *(External—NOT VERIFIED until performed.)*
- [ ] **recovery** (`Recovery and restore rehearsal`): production-scale isolated restore with matching backup/MFA keys; measured RPO/RTO; data consistency/smoke; provider PITR evidence if claimed; side-effect/tenant reconciliation. *(External—NOT VERIFIED until performed.)*
- [ ] **security** (`Security review`): focused review of changed code/config, shell-safe command arrays, URL/TLS/redirect/SSRF controls, secret redaction, forwarded-header trust, file/path safety, container/GitHub permissions, auth/MFA/tenant/backup/migration boundaries; dependency/secret checks available; no claim of external scans.
- [ ] **rollback** (`Rollback and forward recovery`): documented default forward-fix; exact rollback compatibility/decision owners; isolated rehearsal evidence with exact image/revision pair and limits; no destructive automatic downgrade/restore.
- [ ] **operator_approval** (`External operator approval`): named authorized approver, timestamp, change/approval reference; confirms risks/limitations/rollback readiness; separate from technical checks and never inferred from repository success. *(External—NOT VERIFIED until recorded.)*
- [ ] **post_deploy_verification** (`Post-deploy verification`): authorized production deployment observed; smoke/verify-runtime/monitoring results, backup reference, operator and deviations recorded; launch gate and closure signed. *(External—NOT VERIFIED until performed.)*

## Acceptance rules

1. A `FAIL` in any mandatory category blocks launch. Do not suppress, re-label or downgrade failures to get a decision.
2. Missing, unknown or local-only external evidence remains `NOT_VERIFIED`; local rehearsal cannot be promoted to production evidence manually—the gate records `counts_as_production_evidence=false` and downgrades local scopes.
3. Warnings remain warnings; they do not become PASS and yield at most `READY_FOR_OPERATOR_REVIEW` until resolved or explicitly accepted with recorded evidence.
4. Evidence older than the configured max age (default 72h) or tied to a different release/expected identity blocks; regenerate evidence for the actual target release.
5. All 15 PASS still yields `PRODUCTION_ACCEPTANCE_PENDING`; an operator must separately authorize production acceptance/change closure. The repository is never the approver.
6. Record evidence/sanitized outputs/approvals outside source control or in an approved restricted system; never include secrets, credentials, tokens, raw URLs or customer data.
