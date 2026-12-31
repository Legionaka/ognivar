# Production deployment verification workflow

**Status:** Manual, read-only verification of an already-running staging or production API. This workflow does not provision infrastructure, deploy containers, run migrations, change secrets, or grant production acceptance.

## Purpose

The repository already provides the non-mutating API smoke checker in `app.smoke`. This workflow makes it repeatable from GitHub Actions against a real HTTPS endpoint and preserves a JSON report for review.

The workflow:

- Can be dispatched manually only, and only when the selected ref is `main`.
- Requires an explicit target environment (`staging` or `production`), API origin, version, full commit SHA and release ID.
- Uses the selected GitHub Environment so its protection rules and environment-scoped secrets apply.
- Installs the locked runtime dependencies and invokes `python -m app.smoke`.
- Verifies HTTPS liveness (`/health`), readiness/database status (`/ready`), release/environment/schema diagnostics (`/status`), unauthenticated API protection (`/api/v1/services`) and metrics access restriction (`/metrics`).
- Performs authenticated metrics and API checks only when the corresponding optional environment secret is configured.
- Uploads the JSON report even when the smoke checker returns a failure, then fails the workflow if verification did not pass.

The checker uses TLS verification, bounded request timeouts and disabled redirects. It requires an explicit origin with no path, query, fragment or embedded credentials; non-loopback targets must use HTTPS.

## One-time GitHub setup

Create two GitHub repository Environments named exactly `staging` and `production` under **Settings → Environments**.

For each environment:

1. Configure deployment branch restrictions so only `main` is allowed.
2. Configure required reviewers / environment protection appropriate to the environment. Production should require an authorized reviewer before the job receives its environment secrets.
3. Optionally add `OGNIVAR_METRICS_TOKEN` when the target's metrics endpoint requires a bearer token and an authenticated metrics check is desired.
4. Optionally add `OGNIVAR_VERIFICATION_API_KEY` when an API key is available for a non-mutating authenticated `GET /api/v1/services` check.

Do not add database URLs, migration credentials, backup encryption keys, MFA keys, bootstrap keys or unrelated application secrets. This workflow has no need for them. Do not place secrets in workflow inputs.

## Run a verification

1. Ensure the target API has already been deployed and is reachable from GitHub-hosted runners over public HTTPS. This workflow is not a deployment trigger.
2. Open **Actions → Production Deployment Verification → Run workflow**.
3. Select the `main` branch and the matching GitHub Environment.
4. Supply the API origin (for example `https://monitor.example.com`), expected version, exact 40-character source commit SHA and exact release ID from the release manifest / deployed `/status` metadata.
5. Run the workflow. If the selected GitHub Environment has protection rules, the required approval must be completed before the job proceeds.
6. Review the workflow result and download the `production-verification-*` artifact. A failed run retains the report so the failing check can be diagnosed.

The expected release values must describe the image actually running at the target. Do not use the current `main` SHA unless that exact commit has been deployed.

## Evidence and limits

A passing report is evidence that the externally reachable API answered the tested HTTP requests from the GitHub Actions runner at the observation time and reported the expected version, commit, release ID, environment, database readiness and schema compatibility.

It does **not** independently prove:

- Worker process health, queue processing, scheduler exclusivity or background delivery.
- Host / container configuration, private-network isolation, egress firewall policy or trusted-proxy correctness.
- Database role privileges, provider limits, backup storage reachability, provider PITR or restore/recovery objectives.
- Prometheus scrape coverage, alert routing, actual notification delivery or operator acknowledgement.
- Load capacity, high availability, disaster recovery or business continuity.
- Authorization to launch or acceptance by an operator.

The report can support the `post_deploy_verification` evidence category in [the production acceptance checklist](production-acceptance-checklist.md), but it cannot satisfy the other categories by implication. Local rehearsals and this workflow's HTTP observations must not be represented as complete production acceptance. The launch-readiness gate continues to require separate, fresh, release-matched production evidence and explicit operator approval.

## Safety boundary

The workflow has `contents: read` permission only. It does not publish images, request an OIDC token, access the database directly, run migration or backup commands, issue HTTP mutations, restart services, or alter DNS / firewall / secret-manager settings.
