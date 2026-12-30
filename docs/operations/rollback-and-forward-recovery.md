# Rollback and forward recovery

This document is retained as a compatibility entry point. The canonical rollback, forward-fix, downgrade, configuration rollback and backup-restore/DR contract is [production rollback](production-rollback.md).

Summary: default to **forward-fix**; application/worker/config rollback only with documented compatibility and owner approval; no automated destructive database downgrade or startup migration; backup restore/DR only to an isolated target with matching backup/MFA keys and authorization; never use rollback to bypass MFA/security controls. Isolated rehearsal evidence and its exact image/revision pair limits are recorded in [production rollback](production-rollback.md) and [release evidence](release-evidence.md).

## Related documents

- [Production rollback](production-rollback.md)
- [Controlled launch](controlled-launch.md)
- [Production deployment](production-deployment.md)
- [Disaster recovery](../disaster-recovery.md)
- [Operations runbook](../operations-runbook.md#rollback)
