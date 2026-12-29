# Verification and release evidence

## Latest verified repository state

- **Branch:** `feat/milestone-7-9-production-release-readiness` (base `main` commit `5b2429376e7a1de660b55ea7e6abc71acb5f7f42`)
- **Validated implementation and container commit:** `5b8be684d8cb3f67cd909623e8e4d3b03b3ca371`
- **Pull request:** [PR #57 — feat: production deployment and release readiness](https://github.com/Legionaka/ognivar/pull/57)
- **Verified:** 29 December 2026
- **Code-validation GitHub Actions runs:** [push run 52608150659](https://github.com/Legionaka/ognivar/actions/runs/52608150659) and [pull_request run 52608162982](https://github.com/Legionaka/ognivar/actions/runs/52608162982); both completed successfully. The CI test job passed 584 tests with 173 warnings in 2:25 (86% coverage, 11,867 statements / 1,621 missed), validated 4 groups / 25 Prometheus rules, built the labeled runtime image and passed all Compose/runtime topology checks. Documentation-only follow-up commits are validated by the same workflow and reported in PR #57 checks.

The M7.9 implementation adds production configuration validation, API/worker lifecycle and health contracts, controlled migration tooling, release metadata/tooling, deployment smoke checks, container/Compose hardening, deployment alerts and operations documentation. No Alembic migration was added; the single repository head remains `0022_mfa_lifecycle_maintenance`. No production infrastructure was accessed or changed.

## Local validation evidence

Local validation was run on Windows 10 Git Bash with Python 3.12.16, uv 0.14.0, Docker 29.8.2, Compose v5.6.0, local PostgreSQL 17 (server 17.12), PostgreSQL client tools 18.4 and Prometheus v3.2.1, using synthetic credentials and disposable databases only.

| Check | Result | Evidence |
|---|---|---|
| Ruff lint | Passed | `uv run ruff check app tests alembic` — all checks passed |
| Ruff formatting | Passed | `uv run ruff format --check app tests alembic` — 127 files already formatted |
| Unit-only subset | 542 passed, 27 PostgreSQL-gated skips | `uv run pytest tests --ignore=... -rs` (exit 0, 285.65s) |
| PostgreSQL-backed full suite | 584 passed, 0 skipped, 173 warnings | `uv run pytest -rs --cov=app --cov-report=term-missing` against PostgreSQL 17 with `pg_dump`/`pg_restore` (exit 0, 815.59s) |
| Coverage | 86% | 11,867 statements, 1,645 missed |
| Prometheus rules | Passed | `promtool check config`, `check rules` and `test rules`: 4 groups / 25 rules |
| Compose validation | Passed | Local, monitoring profile and Neon Compose configs validated; Neon topology assertions passed |
| Release-candidate image | Passed | Built from commit `5b8be68` with explicit revision/timestamp/release args (35.7s); OCI labels, UID 10001, no `/app/.git`, PostgreSQL client tools and `/ready` healthcheck verified |
| Container smoke | Passed | Production-mode API ready after 11s; `/health` 200, `/ready` 200, `/status` release match, unauth `/metrics` 401, authenticated `/metrics` 200, `app.smoke` exit 0 (5 checks), `verify-runtime` exit 0, worker one-shot exit 0, graceful stop exit 0 with `api.shutdown.completed` |
| Migration preflight/apply | Passed | Fresh disposable PG17: preflight exit 10 (`fresh_database`), controlled apply exit 0 at `0022_mfa_lifecycle_maintenance`, current preflight exit 0, offline SQL 55,433 bytes containing `0022`, `heads` single head |
| Migration/backup/rollback rehearsals | Passed with stated limits | Isolated scenarios A–E described below; no production recovery or general rolling-upgrade safety claimed |
| Secret redaction scan | Passed | Changed-file scan found only synthetic test credentials, placeholders and CI fixtures; no real secrets |

## Isolated local deployment rehearsal

Performed in an isolated temporary workspace/network with fresh PostgreSQL 17 containers, synthetic records and encryption keys; never production or customer data.

- **Scenario A — fresh deployment:** fresh migration apply, API/worker startup, 5-check smoke, authenticated metrics, runtime release verification and graceful shutdown.
- **Scenario B — restart/recovery:** API and database restart preserved data; database outage returned `/health` 200, `/ready` 503 and sanitized degraded `/status`; readiness recovered after database restart.
- **Scenario C — controlled upgrade:** database at `0021` with synthetic data; preflight reported `upgrade_required`, API failed closed with `schema_upgrade_required` without schema mutation; controlled apply reached `0022` with data preserved and smoke passed.
- **Scenario D — rollback rehearsal:** previous `origin/main` image ran against a fresh database at head `0022` with synthetic data; `/health` 200, `/ready` 200, API key/session authentication and tenant-scoped service access passed, worker one-shot exited 0, and schema/data remained intact. Limitation: the previous image does not expose `/status` (404), so M7.9 smoke/verify-runtime diagnostics do not apply to that image; this does not prove rollback safety across older schema-changing releases.
- **Scenario E — encrypted backup recovery regression:** isolated loopback PG17 source at head `0022` with synthetic organization/user/service/incident/API key/MFA data; backup create/verify passed, isolated restore rehearsed and validated DB/schema/MFA/worker/target-local checks, tenant isolation and API key/session access, standalone smoke passed, retention dry-run protected the newest backup, and reports explicitly recorded `production_recovery_performed: false` / `production_recovery_verified: false` with classification `isolated_rehearsal_not_production_recovery`. Compose backup source host `db` remains intentionally stricter (loopback-only backup CLI transport rule) and was not weakened.

Local rehearsal timings and results in this document are isolated test evidence, not production performance or recovery-time guarantees.

## What this does not prove

A green CI run validates the checked-in code and isolated test environment. It does not prove that a live deployment has safe ingress/egress rules, restricted `/metrics` scraping, correct production secrets, configured backups, a successful production restore drill, operational alert delivery/routing or acceptable production load behaviour. The local rehearsal does not constitute production acceptance or authorize production deployment, live database changes, credential rotation or customer-data recovery.

Before public launch, complete the environment-specific controls in [production-readiness.md](production-readiness.md) and [operations/release-acceptance-checklist.md](operations/release-acceptance-checklist.md), and record the outcome using [operations-runbook.md](operations-runbook.md). Do not treat CI or local rehearsal success as production approval.
