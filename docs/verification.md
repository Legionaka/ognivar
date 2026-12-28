# Verification and release evidence

## Latest verified repository state

**Branch:** `main`  
**Commit:** `8cd8aa0e7580cc20166854d940a52892341c2cf8`  
**Verified:** 27 December 2026  
**GitHub Actions run:** [CI run 52181796704](https://github.com/Legionaka/ognivar/actions/runs/52181796704)

The latest main-branch CI run completed successfully.

| Check | Result | Evidence |
|---|---|---|
| Ruff lint | Passed | `ruff check app tests alembic` |
| Ruff formatting | Passed | `ruff format --check app tests alembic` |
| Automated suite | 240 passed | `pytest --cov=app --cov-report=term-missing` |
| Application coverage | 90% | CI coverage summary |
| PostgreSQL integration | Passed | PostgreSQL 17 service provisioned for the test job |
| Compose configuration | Passed | Local and Neon Compose validation |
| Runtime image | Passed | Docker build completed |
| Runtime import smoke test | Passed | Application imports from the built image |

## What this does not prove

A green CI run validates the checked-in code and isolated test environment. It does not prove that a live deployment has safe ingress/egress rules, restricted `/metrics` scraping, correct production secrets, configured backups, a successful restore drill, operational alert routing or acceptable production load behaviour.

Before public launch, complete the environment-specific controls in [production-readiness.md](production-readiness.md) and record the outcome using [operations-runbook.md](operations-runbook.md). Do not treat CI success as production approval.
