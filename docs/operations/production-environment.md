# Production environment model

**Status:** Contract and validation tooling only. The repository does not provision environments, inject production secrets or certify any live deployment.

OGNIVAR Monitor separates `development`, `test`, `staging` and `production` (`prod` normalizes to `production`). Environment is explicit in `APP_ENV` and in deployment commands; there is no automatic promotion, environment discovery or production fallback. Each environment must use isolated PostgreSQL databases, credentials, backup storage/prefixes and monitoring targets.

## Environment separation

| Environment | Runtime database | Validation strictness | Secret / placeholder policy | Intended use |
|---|---|---|---|---|
| `development` | SQLite default or local Compose PostgreSQL | Warning-oriented; unsafe only for migration pooler URL | Development placeholders allowed; never reuse for staging/production | Local development, bootstrap provisioning |
| `test` | Isolated test SQLite or disposable PostgreSQL | Test-focused; no production acceptance | Synthetic values only | Automated unit/integration tests |
| `staging` | Production-like PostgreSQL with TLS; separate database/credentials | Strict production-like validation (`staging` is strict) | Placeholders rejected; separate non-production secret set | Isolated production rehearsal and deployment verification |
| `production` | Managed PostgreSQL (pooled runtime URL plus direct migration/backup URL) | Fail-closed strict validation | Approved secret-manager values only; placeholders rejected | Authorized operator deployment only |

Staging should mirror production topology (same container image, role split, read-only/rootless runtime, external env injection, TLS, schema compatibility check enabled, monitoring/backup paths) while using synthetic or non-customer data and separate credentials. Staging evidence is rehearsal evidence, not production acceptance evidence.

## Fail-closed production checks

Strict validation (`staging` and `production`) rejects:

- non-PostgreSQL runtime/migration database URLs, missing hosts/passwords and missing TLS (`sslmode` must be `require`, `verify-ca` or `verify-full` for remote hosts);
- Neon `-pooler` hostnames for migrations/backup direct URLs;
- example or placeholder secret values (`replace-with`, `changeme`, `change-me`, `ognivar_dev_password`);
- disabled schema compatibility checks or debug logging in production;
- missing bootstrap key while bootstrap provisioning is enabled.

Warnings (for example missing metrics token, missing MFA key on API, unset public action URL or incomplete release metadata) do not silently become PASS; they remain warnings in validation and must be resolved or explicitly accepted before launch. API and worker startup run the same validation and fail closed on configuration errors.

Development and test defaults remain usable (SQLite and local Compose values), but code must not deploy with `APP_ENV=development` or `APP_ENV=test` into staging/production. Changing `APP_ENV` or secrets requires a controlled restart/redeploy; the value is read at process startup.

## Environment inventory contract

`app.environment_inventory` defines the canonical environment-variable inventory with categories, role applicability, required/optional classification and secret metadata. It never emits values.

```bash
# Human-readable sanitized inventory
uv run python -m app.environment_inventory --environment production --json

# Role-specific required/missing report (exit 0 valid, 1 missing/invalid)
uv run python -m app.environment_inventory --role api --environment production --missing --json

# Include the sanitized runtime configuration summary
uv run python -m app.environment_inventory --role worker --environment production --summary --json
```

The JSON payload includes inventory metadata, configured/unknown environment names (never values), validation results and optional sanitized summary. `--missing` reports missing or invalid required settings by name for the selected role/environment. Secret entries are marked non-displayable. Output can be retained as sanitized release evidence.

## Environment preparation checklist

1. Choose `APP_ENV` explicitly for each workload role; never derive it from request data or hostname.
2. Provision a separate database, least-privilege roles, direct migration/backup URL and TLS certificates/CA material for each environment.
3. Inject non-secret configuration and secrets from the provider secret store at deploy time (see [production secrets](production-secrets.md)).
4. Validate per role before rollout:
   `uv run python -m app.runtime_config --role <role> --environment <env> --json` and `python -m app.secret_contract --role <role> --environment <env> --json`.
5. Run the deployment preflight in `config-only` mode locally/CI, and explicitly authorize database checks only against the intended environment (see [production database](production-database.md)).
6. Record the environment, release identity and sanitized configuration summary in release evidence (see [release evidence](release-evidence.md)).

External provisioning (managed PostgreSQL/Neon, secret manager, DNS/TLS, registry, monitoring delivery, network policy) remains operator-owned and is not performed by this repository.
