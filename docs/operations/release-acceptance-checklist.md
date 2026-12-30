# Release acceptance checklist (repository/local pre-acceptance)

**Status:** Supporting checklist for repository and isolated local validation only. It does not make OGNIVAR production-ready. The canonical production acceptance model is [production acceptance checklist](production-acceptance-checklist.md), evaluated by `python -m app.launch_readiness` with 15 evidence categories; production acceptance requires authorized target-environment evidence and separate explicit operator acceptance and is never emitted as `PRODUCTION_READY`.

## Classification legend

- **A — Repository validated:** automated static/unit/integration checks in CI/local (no external infrastructure).
- **B — Isolated local rehearsal:** disposable PostgreSQL 17/Docker/synthetic secrets/data; proves tooling/contracts only, not production performance, recovery or network behavior.
- **C — Target infrastructure validation required:** authorized target secret injection, managed DB/Neon roles/TLS, registry digest/scanning/provenance, ingress/DNS/TLS/firewall, off-host backups/PITR, monitoring routing/delivery/acknowledgement, capacity/load, deployment approval.
- **D — Production acceptance pending/recorded:** only after authorized target deployment and operator evidence; never inferred from A/B/C plans.

## A. Repository validation

- [ ] Ruff lint/format, full unit suite and PostgreSQL-gated integration suite pass; no unexplained skips.
- [ ] Environment inventory/config/secret contract tests pass; staging/production strict checks reject placeholders, weak DB TLS, pooled migration URLs and disabled schema checks; development/test remain usable.
- [ ] Database preflight/readiness tests prove config-only makes no connection, connectivity requires explicit authorization, reports are sanitized, `mutations_performed=false`, and TLS is never disabled.
- [ ] Deployment manifest/preflight/launch-readiness tests prove deterministic sanitized output, NOT_VERIFIED handling, release/staleness checks, local rehearsal downgrade, warnings not promoted, operator approval separate and never `PRODUCTION_READY`.
- [ ] Release artifact validation tests prove truthful labels/build args, locked production dependencies, required tools, checksums, no publish/deploy and revision-tied evidence.
- [ ] Migration control tests prove advisory lock, timeout/concurrency/fresh/upgrade/multi-head/unknown/failure/post-verify handling, no automatic downgrade or startup migrations; single head `0022_mfa_lifecycle_maintenance`.
- [ ] Smoke tests cover explicit target, no redirects, TLS verification, bounded timeouts, sanitized output, stable exits, release/environment/dependency/schema/auth/metrics boundaries and authenticated env-var checks.
- [ ] Container/Compose tests validate non-root/read-only/tmpfs/no-new-privileges/cap drop, no Docker socket/privileged/host network, no embedded credentials, loopback-only API, disabled non-HTTP healthchecks and explicit migration order; CI builds/smoke-tests image and validates local/Neon/production Compose with synthetic config.
- [ ] Prometheus config/rules/tests pass (4 groups/25 rules); backup/restore/encryption/readiness tests pass; docs/env/alerts consistency and secret review/gitleaks-style checks pass where available.

## B. Isolated local rehearsal

- [ ] Fresh disposable PostgreSQL 17 + synthetic credentials/records/storage/local monitoring; Scenarios A–H (fresh deploy, DB dependency failure, release mismatch, config failure, migration concurrency, backup recovery regression, rollback rehearsal, launch gate) executed as applicable with exact commands/versions/durations/results/limits recorded.
- [ ] No production deployment, cloud provisioning, image publication, live Neon/database mutation, credential rotation, DNS change, external alert or destructive recovery performed.
- [ ] Evidence labeled `local_rehearsal`; never promoted to production acceptance.

## C/D. Target infrastructure and acceptance

Complete the 15 evidence categories in [production acceptance checklist](production-acceptance-checklist.md) and [release evidence](release-evidence.md), including target infrastructure validation (C) and authorized post-deploy/operator acceptance (D). Do not collapse partial/local/unverified items into "complete".
