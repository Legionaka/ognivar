**Status:** Workflow, manifest tooling and policy enforcement are implemented in the repository. Actual registry publication, SBOM generation, vulnerability scanning, provenance attestation and image promotion require a GitHub Actions run on a trusted event (push to `main` or a release tag). External registry configuration and promotion decisions remain operator responsibilities.

## Single-build artifact flow

The trusted publication workflow invokes `docker/build-push-action` exactly once. The separate PR validation job builds an unpublished candidate and is not part of the trusted publication build:

1. **Build and publish** — one action invocation builds the tested commit with release metadata and pushes commit-SHA/version tags to GHCR.
2. **Digest output** — the build action's `steps.build.outputs.digest` is the authoritative image digest; it is passed between jobs as a job output.
3. **Digest-pinned smoke test** — the published image is pulled and exercised by that exact digest (imports, release metadata, non-root UID). No second build occurs.
5. **SBOM** — CycloneDX SBOM generated from the exact published image digest.
6. **Vulnerability scan** — Trivy scans the exact published image digest.
7. **Provenance attestation** — GitHub artifact attestation generated for the exact published image digest.
8. **Provenance verification** — attestation independently verified against repository, source commit, workflow identity, and subject image digest.
9. **Release manifest** — JSON manifest records the exact digest plus all evidence (SBOM, scan, provenance, run identity).
10. **Verification/promotion** — all subsequent steps reference the same digest; no rebuild for promotion.

There is no second image build or publication anywhere in the pipeline.

## Registry strategy

- **Registry:** GitHub Container Registry (GHCR) — `ghcr.io/legionaka/ognivar-monitor`.
- **Rationale:** GHCR integrates with the existing GitHub Actions infrastructure, requires no additional account or billing, supports OIDC short-lived authentication, and provides public/private image distribution controlled by repository visibility.
- **Authentication:** `GITHUB_TOKEN` with `packages: write` permission (workflow-scoped, short-lived). No long-lived registry credentials are stored.
- **Repository ownership:** `Legionaka/ognivar` owns the package. Package visibility follows repository visibility.
- **Retention:** GHCR retains images according to GitHub's package retention policy. Operators should configure retention rules in the repository settings.
- **Deployment pull:** Any runner with `GITHUB_TOKEN` or a PAT with `read:packages` can pull. Production deployment uses digest references, not tags.
- **External configuration required:** None beyond standard GitHub repository settings. GHCR is enabled by default for public repositories.

## Image identity and immutable tagging

- **Primary immutable identifier:** Full Git commit SHA — `ghcr.io/legionaka/ognivar-monitor:<sha>`.
- **Ultimate artifact identity:** Image digest — `ghcr.io/legionaka/ognivar-monitor@sha256:<digest>`. The digest, not the tag, is the authoritative deployment identity.
- **Convenience aliases:** Version tag (`0.3.0`) and `latest`-style aliases are mutable and must never be used as the deployment identity.
- **OCI metadata:** `org.opencontainers.image.title`, `version`, `revision`, `created`, `source`, `com.ognivar.release.id`.
- **Build timestamp:** UTC ISO-8601 timestamp recorded at build time.
- **Source repository metadata:** `org.opencontainers.image.source=https://github.com/Legionaka/ognivar`.

## Reproducible and controlled builds

- **Base image:** `python:3.12.16-alpine3.25` in separate builder and runtime stages. Both stages apply current Alpine package updates during build; the runtime installs the PostgreSQL 17 client tools from the Alpine 3.25 repositories.
- **Dependency installation:** `uv 0.14.0` runs `uv sync --locked --no-dev` using `uv.lock`; the final runtime stage receives only the virtual environment and application files, not uv itself.
- **Build context exclusions:** `.dockerignore` excludes `.git`, `tests`, `docs`, `monitoring`, `scripts`, `*.db`, and build caches.
- **Non-root execution:** Container runs as `appuser` (UID/GID 10001).
- **Build-time secrets:** None. Build arguments are limited to release metadata (`APP_VERSION`, `APP_REVISION`, `BUILD_TIMESTAMP`, `RELEASE_ID`). The Dockerfile rejects any build argument containing `KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `DATABASE_URL`, or `CREDENTIAL`.
- **Build caching:** GitHub Actions cache (`type=gha`) for layer caching.
- **Sources of nondeterminism:** Base image tag updates, Alpine package versions, and build timestamp. Verifiable provenance and digest integrity provide the trust anchor instead of exact reproducibility.

## Software Bill of Materials (SBOM)

- **Tool:** Trivy (`aquasec/trivy:0.77.0`) — pinned to a reviewed release.
- **Format:** CycloneDX JSON (`sbom.cdx.json`).
- **Source:** Final published container image, not the Python source tree.
- **Association:** SBOM is generated from the exact image digest and preserved as a CI artifact. SBOM SHA-256 is recorded in the release manifest.
- **Contents:** Application and operating-system package components.
- **Traceability:** SBOM is tied to the source commit via the image digest.
- **Pipeline gate:** SBOM generation failure blocks publication.
- **Retrieval:** Download the `sbom` artifact from the GitHub Actions run.
- **Verification:** Compare the SBOM's image digest with the published image digest.

## Container vulnerability scanning

- **Tool:** Trivy (`aquasec/trivy:0.77.0`) — pinned — scans the final built image (OS + application dependencies).
- **Output:** Machine-readable JSON (`scan.json`).
- **Severity policy:**
  - **Critical:** Block publication. Must be resolved or have an approved exception.
  - **High:** Block publication. Must be resolved or have an approved exception.
  - **Medium:** Warning. Does not block publication but must be documented.
  - **Low:** Informational. Does not block publication.
  - **Unfixed:** Recorded. High-severity unfixed findings block publication.
  - **No fix available:** Documented exception process required.
- **Exception process:** An exception must contain: vulnerability identifier, affected component, severity, technical justification, compensating controls, expiration/review date, and approval responsibility.
- **No blanket exclusions:** Scanner exclusions are never used to achieve a green workflow.
- **Scan results:** Uploaded before policy enforcement and retained as CI artifacts even when the policy fails. PR candidate and trusted published-image reports are associated with their respective image identities.
- **Malformed scanner output:** Treated as fail-closed; blocks publication.

## Build provenance and attestations

- **Mechanism:** GitHub artifact attestation (`actions/attest@v4`) for the exact published image digest.
- **Identifies:** Source repository, source commit, workflow identity, build invocation, published image digest, and build environment information.
- **Permissions:** `id-token: write` for OIDC; `packages: write` for registry push. No long-lived credentials.
- **Restrictions:** Attestation is only generated from push events to protected branches or release tags. Forked pull requests cannot trigger publication.
- **Verification:** The CI workflow runs `gh attestation verify` with the expected repository, exact signer workflow, source commit digest, source ref, and subject image digest. Verification relies on the command's cryptographic success exit status, not output-text matching.
- **Documentation:** See GitHub's attestation documentation for independent verification procedures.

## Secure image publication

- **Trusted events only:** Publication occurs only on `push` to `main` or `refs/tags/v*`. Pull requests (including forked) cannot publish.
- **Single publication build:** the trusted job invokes the build/push action once, then pulls and smoke-tests that same published digest.
- **Minimal permissions:** `contents: read`, `id-token: write`, `packages: write`. `security-events: write` only on the scan job for SARIF upload.
- **Short-lived authentication:** OIDC token via `GITHUB_TOKEN`. No stored registry credentials.
- **Artifact identity:** the build action's digest output is authoritative for every evidence job. The commit-SHA tag is a traceability tag; deployment identity is the immutable digest.
- **Failure gates:** SBOM generation, vulnerability scanning, provenance generation, and provenance verification must all succeed before the release manifest is produced. The manifest job depends on all three.
- **No rebuild for promotion:** Promotion uses the exact already-built artifact by digest.

## PR-only image verification

On pull requests, the `validate` job builds and smoke-tests the candidate image without publishing:

- Builds the candidate image with commit-SHA release metadata.
- Smoke-tests imports, release metadata, and non-root execution.
- Runs Trivy against the locally loaded candidate image and uploads the JSON report even when the severity gate fails.
- Does not log in to GHCR.
- Does not push images.
- Does not generate production release attestations.
- Does not expose publishing permissions to pull-request code.

Trusted publication remains restricted to approved push/tag events.

## Artifact verification and promotion

An operator or trusted deployment workflow verifies:

1. The image exists in the expected registry (`ghcr.io/legionaka/ognivar-monitor`).
2. Its digest matches the recorded release digest.
3. Its provenance identifies the expected repository and source commit.
4. Its attestation is valid (cryptographically verified via `gh attestation verify`).
5. Its SBOM corresponds to the same artifact (matching digest).
6. Its vulnerability scan satisfies the release policy (no CRITICAL/HIGH).
7. The artifact is eligible for promotion (verification status `passed`).

**Promotion uses the exact already-built artifact.** No rebuild for production promotion. The digest, not the tag, is the promotion reference.

**Verification process:** Download the `release-manifest` artifact from the GitHub Actions run. Use `app.supply_chain_manifest validate <manifest>` to validate the schema and consistency. Verify the provenance with `gh attestation verify`. Compare the SBOM digest with the published image digest.

**Failure conditions:** Missing attestation, invalid attestation, repository mismatch, commit mismatch, digest mismatch, unverified provenance, or scan policy violation block promotion.

## Release manifest

- **Format:** JSON (`ognivar-release-manifest.json`).
- **Schema version:** `1.0`.
- **Fields:** Application version, Git commit SHA, repository, image registry, image name, image tag, image digest, build workflow run ID and URL, SBOM reference/format/SHA-256, vulnerability scan reference/result/policy-outcome, provenance reference/verified, publication timestamp, release verification status.
- **Validation:** `app.supply_chain_manifest validate <file>` validates schema and consistency (image reference agrees with registry/image/digest; release and source commits agree; commit SHA format; SBOM checksum; provenance verified state; promotion gates reject pending/failed/unavailable evidence).
- **No credentials:** The manifest never stores credentials, secrets, or connection strings.
- **States:** Pending, passed, failed, not_applicable — clearly distinguished. Mandatory evidence must be present for `passed` status.
- **Preservation:** Uploaded as a CI artifact with 90-day retention.
- **Digest:** SHA-256 of the canonical JSON representation.

## Deployment and rollback compatibility

- **Digest-based deployment:** `docker-compose.production.yml` requires `OGNIVAR_IMAGE` as an immutable `registry/repository@sha256:<digest>` reference.
- **Rollback:** Supports redeploying a previously verified digest. The release manifest records the digest and verification status for each release.
- **Manifest inspection:** Operators inspect the release manifest using `app.supply_chain_manifest validate`.
- **Provenance verification:** Operators verify provenance using `gh attestation verify` against the expected repository and source commit.
- **SBOM retrieval:** Download the `sbom` artifact from the GitHub Actions run.
- **Scan evidence retrieval:** Download the `vulnerability-scan` artifact from the GitHub Actions run.
- **Previous known-good artifact:** Identified by its digest in the release manifest and GitHub Actions run history.
- **No destructive changes:** This milestone does not change actual production deployment settings, modify live infrastructure, or remove rollback safeguards.

## GitHub Actions security

- **Job-specific permissions:** Top-level `permissions: contents: read`. Each job declares only the permissions it needs:
  - `validate`: `contents: read` (read-only).
  - `publish`: `contents: read`, `packages: write`, `id-token: write`.
  - `sbom`: `contents: read`.
  - `scan`: `contents: read`, `security-events: write` (SARIF upload only).
  - `attest`: `contents: read`, `packages: write`, `id-token: write`.
  - `verify-provenance`: `contents: read`, `id-token: write`.
  - `manifest`: `contents: read`.
- **Untrusted validation separation:** The `validate` job runs on all events (including PRs) with read-only permissions. The `publish` job only runs on `push` to `main` or release tags.
- **Forked PR exclusion:** Publication cannot be triggered by forked pull requests because the `publish` job's `if` condition requires `github.event_name == 'push'`.
- **No broad write permissions:** Write permissions (`packages: write`, `security-events: write`) are scoped to specific jobs only.
- **Pinned tools:** Trivy image pinned to `aquasec/trivy:0.77.0`; uv pinned to `0.14.0` in build and CI workflows. Third-party actions use version tags with a documented update strategy.
- **Action update strategy:** Update action versions in a dedicated PR with CI validation. Test the full workflow on a feature branch before merging to `main`.
- **Workflow artifacts:** Retained for 30-90 days. SBOM, scan, provenance, and manifest are preserved as downloadable artifacts.

## External configuration requirements

The following cannot be performed through GitHub Actions and must be configured by operators:

1. **GHCR package visibility:** Set package visibility to match repository visibility in GitHub repository settings.
2. **GHCR retention policy:** Configure image retention rules in GitHub repository settings.
3. **Branch protection:** Ensure `main` branch is protected and requires CI checks before merge.
4. **Environment protection:** (Optional) Configure GitHub Environments for production promotion with required reviewers.
5. **Vulnerability exception process:** Document and approve any vulnerability exceptions per the exception process defined above.

## Known limitations

- **No exact reproducibility:** Base image and apt package versions may change. Provenance and digest integrity provide the trust anchor.
- **No automated promotion:** Promotion requires manual operator verification and approval. Automated promotion requires external infrastructure not currently available.
- **No live registry validation:** The workflow has not been executed against GHCR. It must be tested on a feature branch or after merge.
- **SBOM completeness:** Trivy generates SBOMs from the final image but may not capture all application-level dependencies (e.g., runtime-loaded modules).
- **Scan coverage:** Trivy scans known vulnerability databases. Zero findings do not guarantee security.
- **Pre-commit evidence:** All supply chain evidence is pending until the workflow runs successfully on `main`.

## Verification and acceptance criteria status

| Criterion | Status |
|---|---|
| Trusted workflow can build container image | Implemented (workflow) — PENDING execution |
| Image published to selected registry | Implemented (workflow) — PENDING execution |
| Image has immutable commit-based identity | Implemented (workflow) — PENDING execution |
| Published digest captured | Implemented (workflow) — PENDING execution |
| SBOM generated for exact image | Implemented (workflow) — PENDING execution |
| Vulnerability scanning runs against exact image | Implemented (workflow) — PENDING execution |
| Severity policy enforced | Implemented (workflow) — PENDING execution |
| Build provenance generated and verifiable | Implemented (workflow) — PENDING execution |
| Provenance independently verified | Implemented (workflow) — PENDING execution |
| Release manifest generated and validated | Implemented (workflow + tooling) — PENDING execution |
| Artifact verification checks repository, commit, digest, provenance | Implemented (tooling) — PENDING execution |
| Promotion references same verified artifact without rebuilding | Documented |
| Rollback documentation supports previously verified digests | Implemented (docs) |
| PR-only image build, smoke test, and vulnerability scan (no publish) | Implemented (workflow) |
| Workflow permissions follow least privilege | Implemented (workflow) |
| Forked/untrusted PRs cannot publish | Implemented (workflow) |
| Tests cover security-critical paths (real, not mocked) | Implemented (30 tests) |
| Existing application behavior unchanged | Yes |
| Existing CI remains green | Yes |
| All relevant documentation accurate | Yes |

## Related documents

- [Production deployment](production-deployment.md)
- [Production rollback](production-rollback.md)
- [Release management](release-management.md)
- [Release evidence](release-evidence.md)
- [Controlled launch](controlled-launch.md)
- [Production acceptance checklist](production-acceptance-checklist.md)
- [Architecture](../architecture.md)
- [Production readiness](../production-readiness.md)
