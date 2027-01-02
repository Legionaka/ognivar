# Production operations documentation

These documents define repository-backed production provisioning, deployment, controlled-launch and acceptance contracts. None certifies a live deployment or performs production actions; target infrastructure, secrets, network, storage, monitoring delivery and operator approvals remain external.

- [Production environment model](production-environment.md): development/test/staging/production separation, strict validation, inventory contract and environment checklist.
- [Controlled launch](controlled-launch.md): end-to-end launch sequence, preflight/migration/deploy/smoke sequence, conservative launch gate decisions and external requirements.
- [Production deployment](production-deployment.md): topology/process responsibilities, immutable-image production Compose, release order, container hardening and failure matrix.
- [Production verification workflow](production-verification-workflow.md): manual, read-only GitHub Actions smoke verification for an already-running staging or production API.
- [Production configuration](production-configuration.md): role-aware validation, redacted summaries, runtime/release settings.
- [Production secrets](production-secrets.md): provider-neutral env injection, role-specific secret contract, MFA/backup key rotation, backup decryption and ownership.
- [Production database](production-database.md): TLS/pooling/connection budgets, read-only connectivity preflight and controlled advisory-locked migrations (current head `0023_browser_onboarding`).
- [Production networking](production-networking.md): forwarded-header/trusted-proxy boundaries, metrics auth/allowlists, TLS ingress and external network validation.
- [Production monitoring](production-monitoring.md): metrics label hygiene, Prometheus config/rules/tests, alert coverage and emission→collection→evaluation→routing→delivery→acknowledgement limits.
- [Production backups](production-backups.md): backup readiness classification, M7.7/M7.8 tooling, encryption key ring, S3/local completeness and logical backup vs provider PITR.
- [Production rollback](production-rollback.md): canonical application/config rollback, forward-fix default, downgrade policy, backup restore/DR and isolated rehearsal limits.
- [Production acceptance checklist](production-acceptance-checklist.md): 15 evidence categories, decision/exit rules, local rehearsal downgrade, separate operator approval.
- [Release evidence](release-evidence.md): release identity/artifact validation, sanitized evidence references/templates, staleness/redaction and retention.
- [Health and readiness](health-and-readiness.md): liveness/readiness/diagnostics/metrics contracts, lifecycle states, probes, alerts.
- [Release management](release-management.md): release identity, tooling/wrappers, artifacts, workflow/approval separation.
- [Rollback and forward recovery (legacy entry)](rollback-and-forward-recovery.md): compatibility pointer to canonical production rollback.
- [Deployment troubleshooting](deployment-troubleshooting.md): startup/migration/readiness/worker/container/smoke/alert troubleshooting.
- [Release acceptance checklist](release-acceptance-checklist.md): repository/local pre-acceptance checklist (legacy classification detail).
- [Verification](../verification.md): verification evidence and commands.

Related documents: [operations runbook](../operations-runbook.md), [production readiness](../production-readiness.md), [runtime hardening](../runtime-hardening.md), [disaster recovery](../disaster-recovery.md), [architecture](../architecture.md).
