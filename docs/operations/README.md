# Production operations documentation

Milestone 7.9 adds repository-backed production deployment and release-readiness contracts. Use these documents together; none of them certifies a live deployment.

- [Production deployment](production-deployment.md): supported patterns, release sequence, Compose/container behavior, failure matrix.
- [Production configuration](production-configuration.md): role-aware validation, redaction, new runtime/release settings, secret injection limits.
- [Health and readiness](health-and-readiness.md): liveness/readiness/diagnostics/metrics contracts, lifecycle states, probe bounds, alerts.
- [Release management](release-management.md): release identity, tooling/wrappers, artifacts, workflow and approval separation.
- [Rollback and forward recovery](rollback-and-forward-recovery.md): app rollback, database downgrade policy, forward-fix, backup restore distinction.
- [Deployment troubleshooting](deployment-troubleshooting.md): startup/migration/readiness/worker/container/smoke/alert troubleshooting.
- [Release acceptance checklist](release-acceptance-checklist.md): repository/local/infrastructure/production evidence categories.

Related existing documents: [operations runbook](../operations-runbook.md), [production readiness](../production-readiness.md), [runtime hardening](../runtime-hardening.md), [disaster recovery](../disaster-recovery.md), [architecture](../architecture.md).
