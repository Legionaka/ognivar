# OGNIVAR Monitor milestone 1 verification

## Local verification after CI repair preparation — 23 December 2026

The application package was restored to the Git repository from the Milestone 1 source archive after the first pushed commit omitted the `app/` directory. Ruff findings from the first CI run were corrected, and setuptools package discovery was explicitly limited to the `app` package so editable installation does not mistake the Alembic migration directory for a second top-level Python package.

| Check | Result | Notes |
|---|---|---|
| Python compilation | Passed | `compileall` over `app`, `tests` and `alembic` |
| Automated tests | 26 passed | In-memory SQLite database and mocked HTTP responses |
| Application coverage | 90% | `pytest-cov` |
| Alembic upgrade | Passed | Initial schema created against SQLite |
| Alembic downgrade/re-upgrade | Passed | Migration can be reversed and reapplied |

## Checks still requiring GitHub or Docker verification

- GitHub Actions must pass on this pull request to confirm editable installation, Ruff lint, formatting and the test suite against the restored repository tree.
- Docker image build and PostgreSQL Compose runtime have not been executed in this environment.
- The HTTP checker tests use a mocked transport; no external requests are made.
- PostgreSQL-specific row-lock behaviour (`FOR UPDATE SKIP LOCKED`) needs verification against PostgreSQL in Compose or CI.

The local verification above does not establish a production deployment or readiness for untrusted public monitoring. DNS rebinding protection and network egress isolation remain outstanding before arbitrary customer-provided URLs are accepted.
