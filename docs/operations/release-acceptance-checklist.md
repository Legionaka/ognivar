# Release acceptance checklist

**Status:** Acceptance model only. Completing repository checks or a local rehearsal does not make OGNIVAR production-ready. Production acceptance requires authorized evidence from the actual target environment and remains pending until recorded by an operator.

## Classification legend

- **A — Repository validated:** automated checks/static validation on code in CI/local.
- **B — Local deployment validated:** isolated PostgreSQL/network/Docker rehearsal with synthetic secrets/data; not production performance or recovery.
- **C — Infrastructure validation required:** must be performed in the target hosting environment with real secret injection, managed DB/Neon, off-host storage, registry, ingress/LB, DNS/TLS, monitoring delivery, resource limits/scale and deployment approval.
- **D — Production acceptance pending:** only after authorized production evidence; never inferred from A/B/C planning.

## A. Repository validation

- [ ] Ruff lint/format and full test suite pass; no unexplained skips.
- [ ] Runtime config validation/redaction/role tests pass; production validation rejects placeholders, weak DB TLS, pooled migration URL and disabled schema check.
- [ ] Release metadata tests prove explicit/missing/invalid values, no `.git` requirement, sanitization and API/worker consistency.
- [ ] Migration preflight/classification/offline/SQL tests pass; single Alembic head is verified in CI.
- [ ] Lifecycle/health contracts tested: liveness independent of DB, readiness 503 on DB/schema/lifecycle failure, draining behavior, bounded probe timeout, sanitized `/status`.
- [ ] Worker startup/cancellation/shutdown/duplicate-work/session cleanup tests pass.
- [ ] Smoke CLI tests cover explicit target, TLS/redirect/timeout/invalid response, optional skip vs required failure, exit codes and sanitized output.
- [ ] Docker image build, non-root runtime, backup client tools, Compose local/Neon validation and monitoring profile topology pass in CI.
- [ ] Prometheus config/rules/tests pass with 4 groups/25 rules; container/service health commands documented.
- [ ] Backup regression tests pass (encryption, verification, isolated restore/rehearsal, scheduling/retention, key separation).
- [ ] Release tooling manifest/preflight/build dry-run/verify-runtime tests pass.
- [ ] Secret scan/manual review confirms no credentials, database URLs, backup keys or tokens committed/logged.

## B. Local deployment validation

- [ ] Isolated fresh PostgreSQL 17 + Docker network + synthetic secrets/records.
- [ ] Scenario A fresh deploy: validate config → preflight → migrate → verify head → API ready → worker ready → smoke → metrics/logs → graceful stop → cleanup.
- [ ] Scenario B restart/recovery: API readiness, worker resumes, safe unavailable dependency behavior/liveness, recovery, no synthetic data corruption.
- [ ] Scenario C controlled upgrade/release rehearsal: baseline previous revision/synthetic data → preflight current → apply if needed or confirm unchanged head → start new API/worker → verify data/smoke/release identity.
- [ ] Scenario D rollback rehearsal limited to demonstrably safe isolated case or documented forward-fix rehearsal; no destructive DB downgrade just to satisfy checklist.
- [ ] Scenario E backup/recovery regression using M7.7/M7.8 tools: create/encrypt/verify/restore isolated/smoke/retention dry-run, matching keys and MFA key behavior.
- [ ] Record environment versions, commands, timings, synthetic dataset, revision/migration, results, fixes and limits; do not generalize to production scale/performance.

## C. Target infrastructure validation required

- [ ] Real secrets injected from approved secret manager; rotation owners and procedures assigned; no placeholder values.
- [ ] Managed PostgreSQL/Neon direct migration URL and pooled runtime URL with least-privilege roles; TLS verified; database not publicly accessible.
- [ ] Registry image built/pushed from reviewed commit with immutable digest and verified release labels; deployment/rollback references recorded.
- [ ] Reverse proxy/LB TLS, forwarded-header overwrite, `/health` vs `/ready` probes, rate limits and `/metrics`/`/status` access restrictions configured and tested.
- [ ] Network isolation/egress firewall tested for private/metadata destinations; worker has no public listener.
- [ ] Off-host backup storage (local volume or live-validated S3-compatible) with encryption, state volume, retention/audit policy, scheduled backup exercise and verified alert cooldown.
- [ ] Production-scale isolated backup restore/rehearsal with matching backup/MFA key material and recorded backup age/RTO/RPO.
- [ ] Centralised logs and Prometheus monitoring scrape API/worker; alert rules loaded; owned on-call routing tested separately; no secret/tenant payload leakage.
- [ ] Resource limits, pool budgets, disk/volume sizing, database capacity, worker concurrency/lease settings and backup job durations validated under realistic load.
- [ ] Deployment approval gate, change record, maintenance/customer communication as needed, rollback/forward-fix decision owners available.

## D. Production acceptance pending

- [ ] Authorized production deployment performed following [production deployment](production-deployment.md), with backup reference, migration preflight/apply, API/worker rollout, runtime release verification, smoke report and monitoring observation recorded.
- [ ] Rollback/forward-fix plan explicitly accepted for the release's schema compatibility and security changes (especially MFA).
- [ ] Production launch gates in [production-readiness.md](../production-readiness.md) checked by operators and evidence retained.
- [ ] Incident/rollback contacts and runbooks available; release closure signed by operator.
- [ ] Any limitations/unverified items explicitly accepted and documented; do not collapse partial/infrastructure-pending items to "complete".

## Evidence template

Record per release: commit SHA, release manifest/artifact ID, image digest/tag, environment, operator/approver, UTC timestamps, config validation summaries (sanitized), backup artifact/reference and verification, migration preflight/apply results and revisions, readiness/smoke/verify-runtime outputs, alert/monitoring links (sanitized), deviations and rollback decision. Never include secrets, credentials, customer data or raw database URLs.
