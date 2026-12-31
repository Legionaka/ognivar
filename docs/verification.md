# Verification and release evidence

## Current verified state — Milestone 8.0

- **Canonical commit:** `37c7447b30d52c862550234da42807eb7555d147` (Milestone 8.0 production launch readiness, including the connectivity-check reporting fix).
- **Base revision for pre-commit local rehearsal:** `a25bb7c717d5d5e049ae12308e563ace71baaf09` (Milestone 7.9 merge). The rehearsal image was built from the M8.0 working tree on that base before the final M8.0 commit; it is labeled pre-commit and does not verify the final commit.
- **Code-validation GitHub Actions runs:** [push run 52797525347](https://github.com/Legionaka/ognivar/actions/runs/52797525347) and [pull request run 52797536178](https://github.com/Legionaka/ognivar/actions/runs/52797536178); both completed successfully on the corrected M8.0 commit.
- **CI result:** 694 passing tests and 86% coverage; 4 Prometheus rule groups / 25 rules validated.
- **Scope:** repository and CI evidence. It is not production acceptance, launch approval or proof of target-environment behavior. Local rehearsal evidence is explicitly pre-commit and must be regenerated for the final commit.

An earlier M8.0 CI run failed and was superseded by the corrected commit; the successful results above are the final evidence and must not be read as including the failed run.

## Verification matrix

| Check | Result | Evidence |
|---|---|---|
| Ruff lint | Passed | `uv run ruff check app tests alembic` |
| Ruff formatting | Passed | `uv run ruff format --check app tests alembic` |
| Documentation consistency tests | Passed | `uv run pytest tests/test_production_docs_consistency.py` |
| Full test suite (CI) | 694 passed | Corrected M8.0 CI run; 86% coverage |
| PostgreSQL-gated tests | Run in the CI PostgreSQL job | Full suite includes PostgreSQL-backed integration and concurrency tests |
| Coverage | 86% | CI coverage report; missed-statement counts are intentionally omitted because earlier drafts contained contradictory values |
| Alembic single head | Passed | Single repository head `0022_mfa_lifecycle_maintenance`; no new migration in M8.0 |
| Migration offline/preflight | Passed | Offline SQL generation and read-only preflight at head/current; no schema mutation |
| Compose validation | Passed | Local, monitoring-profile, Neon and production Compose configs validated with synthetic environment files |
| Image build/smoke | Passed | Immutable image build, OCI release labels/args, non-root/read-only checks, `/health`/`/ready`/`/status`, authenticated metrics, smoke and runtime verification |
| Monitoring checks | Passed | `promtool check config`, `check rules` and `test rules`: 4 groups / 25 rules |
| Backup/restore rehearsals | Passed with stated limits | Isolated synthetic PostgreSQL/backup scenarios; not production recovery or PITR |
| Secret redaction scan | Passed | Changed-file scan found only synthetic credentials, placeholders and CI fixtures; no real secrets |

All results are from the corrected M8.0 CI run unless explicitly labeled local/pre-commit. A green run validates the checked-in code and isolated test environment; it does not prove live ingress/egress, restricted `/metrics`, production secrets, configured backups, a production restore drill, alert routing/delivery or acceptable production load behavior.

## Isolated local deployment rehearsal (pre-commit)

Performed in an isolated temporary workspace/network with fresh PostgreSQL 17 containers, synthetic records and encryption keys; never production or customer data. The image was built from the M8.0 working tree on base `a25bb7c717d5d5e049ae12308e563ace71baaf09` before the final M8.0 commit, so this section is pre-commit evidence and must be regenerated after the final commit.

- **Scenario A — fresh provisioning and controlled start:** fresh migration preflight/apply, post-apply preflight, production Compose topology start, `/health`/`/ready`/`/status` release/schema checks, bootstrap key behavior, extended smoke, container hardening and graceful shutdown.
- **Scenario B — database dependency failure:** unreachable database produced connection-failure exits and fail-closed API startup without exposing credentials.
- **Scenario C — release identity/runtime verification:** manifest mismatch detection, `verify-runtime` match/mismatch and smoke diagnostics.
- **Scenario D — invalid production configuration:** rejected TLS/placeholder/debug/bootstrap/schema-check combinations through runtime config, secret contract, deployment preflight and API startup, with no secret values in outputs.
- **Scenario E — concurrent migration execution:** two concurrent migration containers safely serialized under the advisory lock, with one applying and the other observing current; final revision and table count intact.
- **Scenario F — backup and restore rehearsal:** encrypted synthetic backup creation/verification, wrong-key failure, restore into isolated targets, marker-row verification, retention dry-run protection and explicit `production_recovery_verified=false`.
- **Scenario G — rollback compatibility:** previous CI image and current rehearsal image run against the same isolated head-`0022` database; `/health`/`/ready`/expected `/status` behavior, smoke checks and unchanged schema/data; no automatic downgrade or destructive restore.
- **Scenario H — launch readiness gate:** synthetic fixtures exercised `PRODUCTION_ACCEPTANCE_PENDING` (all production-scope PASS, `production_ready=false`), `READY_FOR_REHEARSAL` (local scope downgraded), `BLOCKED` (missing/FAIL/stale/release mismatch) and `READY_FOR_OPERATOR_REVIEW` (one downgraded local category); `PRODUCTION_READY` was never emitted.

The full commands, versions, durations and limits are in [operations/release-evidence.md](operations/release-evidence.md) and [operations/production-rollback.md](operations/production-rollback.md). Local rehearsal timings and results are isolated test evidence, not production performance or recovery-time guarantees.

## Historical M7.9 (superseded)

Milestone 7.9 added production configuration validation, API/worker lifecycle and health contracts, controlled migration tooling, release metadata/tooling, deployment smoke checks, container/Compose hardening, deployment alerts and operations documentation. Its validated implementation/container commit was `5b8be684d8cb3f67cd909623e8e4d3b03b3ca371` (PR #57, base `main` `5b2429376e7a1de660b55ea7e6abc71acb5f7f42`), with 584 passing tests, 4 groups / 25 Prometheus rules, a labeled runtime image and Compose/runtime topology checks. M7.9 is historical: it predates the M8.0 production lifecycle changes and is not current acceptance evidence.

The earlier M7.9 text contained contradictory missed-statement counts without a verified source. This document omits missed-statement counts rather than presenting either number; the corrected M8.0 record uses 694 passing tests and 86% coverage from the corrected CI run.

Before public launch, complete the target-environment items in [production-readiness.md](production-readiness.md), [operations/production-acceptance-checklist.md](operations/production-acceptance-checklist.md), [operations/controlled-launch.md](operations/controlled-launch.md) and [operations/release-evidence.md](operations/release-evidence.md), and record the outcome using [operations-runbook.md](operations-runbook.md). Do not treat CI or local rehearsal success as production approval.

## What this does not prove

A green CI run validates the checked-in code and isolated test environment. It does not prove that a live deployment has safe ingress/egress rules, restricted `/metrics` scraping, correct production secrets, configured backups, a successful production restore drill, operational alert delivery/routing or acceptable production load behavior. The local rehearsal does not constitute production acceptance or authorize production deployment, live database changes, credential rotation or customer-data recovery. Post-commit rehearsal and operator acceptance remain pending until authorized evidence is recorded.