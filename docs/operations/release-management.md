# Release management

**Status:** Release identity, repository tooling, smoke checks and CI validation are implemented. Publishing images, approving deployment and production acceptance remain external operator actions; nothing in this repository pushes, tags or deploys automatically.

## Release identity

Release identity fields (`app.release`):

- `app_version`: default `0.3.0`, overridable with `OGNIVAR_APP_VERSION` / Docker build arg `APP_VERSION`.
- `git_revision`: explicit `OGNIVAR_APP_REVISION` / `APP_REVISION`; otherwise reads git metadata in a source checkout; otherwise explicit sentinel `unavailable`. Production containers do not require `.git`.
- `build_timestamp`: explicit ISO-8601 timestamp with timezone via `OGNIVAR_BUILD_TIMESTAMP` / `BUILD_TIMESTAMP`, normalized to UTC `Z`; absent reports `unavailable`; invalid values fail configuration loading.
- `release_id`: explicit `OGNIVAR_RELEASE_ID` / `RELEASE_ID`, else `<version>+<revision[:12]>` when revision is known, else `unavailable`.

Values are validated against safe identifier patterns, are not secrets, and are logged in sanitized startup/shutdown events, exposed in `/status`, injected into Docker OCI labels (`org.opencontainers.image.*`), and verified against runtime by `verify-runtime`. The runtime never fabricates a commit or timestamp.

## Release artifacts

Repository-defined release evidence consists of:

- Source commit SHA and `release_manifest()` output (`artifact_id`, release fields, Docker build args, `git_required_at_runtime: false`).
- CI logs/test results and built container image digest in the CI run (the workflow builds a candidate image but does not push it).
- Sanitized configuration validation output and summary for each role.
- Migration preflight result and, when applied, controlled migration result.
- Backup reference/verification evidence when a migration is pending.
- Container image tag/digest and OCI labels in the authorized registry (operator/CI publishing step, not implemented here).
- Smoke report, runtime release verification output, operator and timestamps.
- Rollback decision/record if changed.

## Tooling

Python module CLIs with thin repo-root wrappers in `scripts/` (Bash and PowerShell). Wrappers fail fast on command errors and return the Python exit code.

| Command | Purpose | Notes |
|---|---|---|
| `python -m app.release_tooling manifest [--output FILE]` | Emit sanitized release metadata, artifact ID and Docker build args | No secrets; no git required at runtime. |
| `python -m app.release_tooling preflight [--role api] [--environment production] [--check-database] [--json]` | Validate role config, repository heads, sanitized summary and release metadata; optionally read-only DB migration preflight | Non-zero on invalid config/multiple heads/pending migration; does not mutate DB. |
| `python -m app.release_tooling build-image --tag TAG [--dry-run] [--no-cache]` | Validate tag and build local candidate image with release args/labels | Does not push/tag remote or publish. `--dry-run` prints command/artifact ID only. |
| `python -m app.release_tooling verify-runtime --base-url URL [--expected-version/--expected-revision/--expected-release-id] [--allow-local-http] [--json]` | Query `/status` and compare expected release identity | HTTPS required for non-local targets; no TLS bypass; exit 1 on mismatch/error. |
| `python -m app.smoke --base-url URL [--check-metrics] [--allow-local-http] [--json]` | Non-mutating liveness/readiness/diagnostics/auth smoke | Explicit origin; no localhost assumption; loopback HTTP requires flag; no data mutation; exit 0/1/2. |
| `python -m app.runtime_config --role ROLE --environment ENV [--summary] [--json]` | Role-aware configuration validation | Exit 0/1; redacted output. |
| `python -m app.migrations preflight|apply|offline|heads` | Migration readiness/application/SQL/head inspection | See [production deployment](production-deployment.md). `offline` requires a PostgreSQL migration URL (not SQLite). |

Cross-platform wrappers:

    ./scripts/release-preflight.sh --role api --environment production --json
    ./scripts/release-build-image.sh --tag ognivar-monitor:release-candidate --dry-run
    ./scripts/release-smoke.sh --base-url https://status-api.example.invalid --check-metrics --json
    ./scripts/release-verify-runtime.sh --base-url https://status-api.example.invalid --expected-revision <sha> --json

PowerShell equivalents: `./scripts/release-preflight.ps1`, `release-build-image.ps1`, `release-smoke.ps1`, `release-verify-runtime.ps1`. Use placeholders like `.invalid` only as examples; always supply an explicit authorized target. Non-local targets must be HTTPS; TLS verification is never disabled and there is no `--insecure` switch.

## Recommended release workflow

1. **Source selection:** choose reviewed commit on the protected branch; CI triggers on push and pull_request.
2. **Dependency/static validation:** `uv sync --locked --all-groups`, Ruff lint/format, single Alembic head check, CLI interface checks.
3. **Automated tests:** unit/API/worker/metrics/security/migration/PostgreSQL/backup/Compose/container tests run in CI with synthetic data.
4. **Migration/config/security validation:** CI validates Compose configs, Prometheus rules, image build/import/backup tools, runtime monitoring topology and new release-tooling CLI checks. Production configuration validation runs with synthetic test values where applicable; real values must be validated in the target environment.
5. **Image candidate build:** CI builds `ognivar-monitor:ci` and verifies non-root/runtime behavior; `release_tooling build-image` builds a label-bearing local image. No registry push or production publication is performed in this repository.
6. **Deployment approval gate:** external protected environment/change approval confirms reviewed commit, green CI, config/secret readiness, backup decision, migration preflight and authorization.
7. **Migration preflight/apply:** dedicated job as documented; stop before rollout on any incompatibility.
8. **Deployment and post-deploy verification:** API then worker after schema; readiness, `/status` release match, smoke and metrics/alerts verification.
9. **Rollback decision:** based on schema compatibility and observed failures; see [rollback and forward recovery](rollback-and-forward-recovery.md).
10. **Release evidence closure:** record artifacts/links/results/operator. CI success is repository validation, not production acceptance.

## CI permissions and deployment separation

The CI workflow uses `permissions: contents: read`, no repository secrets, synthetic PostgreSQL/Compose credentials, no live Neon or production infrastructure, no automatic production deployment job and no image push. Artifacts are limited to workflow logs/evidence; add protected environment approvals and registry credentials separately when an authorized deployment pipeline is introduced.

## Related documents

- [Production deployment](production-deployment.md)
- [Release acceptance checklist](release-acceptance-checklist.md)
- [Deployment troubleshooting](deployment-troubleshooting.md)

## Artifact publishing and supply chain

Milestone 8.1 adds a GitHub Actions workflow (.github/workflows/release.yml) that builds, publishes, scans and attests container images. See [production artifact publishing](production-artifact-publishing.md) for the full design, including registry strategy, image identity, SBOM, vulnerability policy, provenance, release manifest, verification and promotion process, and external configuration requirements.

Publication occurs only on push to main or release tags. Pull requests (including forked) cannot publish. The workflow generates a release manifest validated by pp.supply_chain_manifest. Promotion uses the exact already-built artifact by digest; no rebuild for production promotion.
