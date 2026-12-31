# Milestone 8.5 — Backend Completion Audit

**Repository:** `Legionaka/ognivar`  
**Audit baseline:** `4334456477fedf06e82e0ee6c6dff82c1ddb556d` (`main`, 2026-12-31)  
**Branch:** `feat/milestone-8-5-backend-completion-audit`  
**Status:** Initial repository-wide inventory and focused static review; deeper verification remains open.

## 1. Executive assessment

OGNIVAR has a broad backend implementation covering monitoring, identity, tenant access, telemetry, incidents, SLOs, notifications, on-call escalation, status-page read models, backups, migrations, runtime lifecycle, and release/supply-chain controls.

The repository is **not yet signed off as backend-complete or production-accepted**. The distinction is deliberate:

- Feature presence and passing automated tests establish repository-level implementation evidence.
- Static review and tests do not establish correctness under every production workload or deployment topology.
- Production acceptance still depends on target-environment evidence and an authorised operator decision, as defined in the existing production acceptance checklist.

No application-code changes are made by this audit baseline. Findings below are evidence-led review items, not claims that unverified defects exist.

## 2. Baseline evidence

| Area | Observed evidence | Assessment |
|---|---|---|
| Main revision | `4334456477fedf06e82e0ee6c6dff82c1ddb556d` | Fixed audit baseline |
| CI | 773 passed; 238 warnings | Passing, warnings require classification |
| Coverage | 86% total line coverage in CI | Useful signal; not a correctness or security guarantee |
| Static checks | Ruff checks passed | Repository lint/format baseline is green |
| Release workflow | Successful on audit baseline | Build, scan, SBOM/provenance and manifest workflow completed |
| Schema history | 22 Alembic revisions through `0022_mfa_lifecycle_maintenance` | Migration review required before sign-off |
| Open PR inventory | PR #23 is still open and 437 commits behind `main` | Stale WIP; review disposition separately, do not merge as-is |

Evidence links:
- [CI run](https://github.com/Legionaka/ognivar/actions/runs/53017024607)
- [Release Supply Chain run](https://github.com/Legionaka/ognivar/actions/runs/53017024658)
- [PR #23](https://github.com/Legionaka/ognivar/pull/23)

## 3. Confirmed implementation inventory

The current source tree contains dedicated modules and tests for:

- Identity, sessions, invitations, email verification, password reset, membership lifecycle and audit events.
- API-key and bearer-session authentication with role-derived scopes.
- TOTP MFA, recovery codes, encrypted secrets, key rotation and lifecycle maintenance.
- Service monitoring, queued checks, DNS-pinned outbound HTTP checks and SSRF validation.
- Telemetry ingestion, metric/series cardinality limits, time-range queries and PostgreSQL concurrency tests.
- Incidents, postmortems, notification delivery, webhook signing, deployment correlation and on-call escalation.
- SLI/SLO calculations, error budgets, burn rates and alert-policy evaluation.
- Public status-page read models.
- Backup creation, verification, encryption, storage abstraction, retention and isolated recovery tooling.
- Runtime configuration, lifecycle/readiness, migration controls, deployment verification and release artifacts.

This inventory confirms code presence only; each system still requires focused correctness review.

## 4. Initial findings and review risks

### AUD-01 — Large application modules increase change and review risk

The repository currently contains several large modules:

| Module | Approximate source size |
|---|---:|
| `app/backup.py` | 130.6 KB |
| `app/api.py` | 111.2 KB |
| `app/worker.py` | 47.5 KB |
| `app/identity.py` | 46.8 KB |

**Assessment:** Maintainability risk, not a confirmed functional defect. Large modules make ownership boundaries, regression isolation and focused review harder. The audit should identify cohesive seams and recommend extraction only where it reduces coupling without changing behavior. Avoid a broad refactor during security/reliability remediation.

### AUD-02 — CI warning volume is not yet classified

The latest successful test run reports 238 warnings.

**Assessment:** Open. The warning categories and sources must be collected and classified (expected dependency/deprecation warnings, application warnings, test warnings, and actionable runtime warnings). Do not suppress warnings globally to obtain a cleaner report.

### AUD-03 — Coverage leaves unexecuted code

The latest CI report records 86% total line coverage.

**Assessment:** Open. Identify uncovered high-risk branches in authentication, tenant authorization, telemetry concurrency, queue leasing/retries, backup restore guards, migration control and release verification. Do not set an arbitrary 100% target; prioritize consequence and branch criticality.

### AUD-04 — Tenant and authorization invariants need cross-resource verification

The authentication layer derives scopes from API-key scopes or membership roles. The service, telemetry and SLO code uses organization-scoped lookup helpers.

**Assessment:** Design appears intentionally tenant-scoped, but sign-off requires a systematic route/resource matrix: list, read, create, update, delete, nested resources, background jobs, public read models, and cross-tenant identifier substitution. Verify that every query and mutation is scoped, including worker-side relationships and webhook/deployment correlation.

### AUD-05 — Telemetry pagination cursor is unsigned

The telemetry cursor is URL-safe base64 JSON containing metric ID, observation timestamp and point ID. The decoder validates structure and metric identity but does not authenticate the cursor.

**Assessment:** Not automatically an authorization vulnerability because the read route must still authenticate and scope the metric to the caller's organization. However, clients can construct or alter cursors, and the API should define whether cursors are intentionally opaque-but-tamperable or integrity-protected. Review query boundary behavior, malformed/oversized cursor handling and stable ordering before deciding whether to sign it. Do not treat signing as a substitute for tenant scoping.

### AUD-06 — Worker lease and retry semantics require failure-injection review

The check worker claims jobs with row locking and a lease timestamp, increments an attempt number, performs the network operation outside the transaction, and checks the attempt number before persisting the result.

**Assessment:** The design includes stale-worker protection. Review must still cover lease expiry versus maximum request duration, duplicate side effects, retry/backoff limits, permanent failure transitions, process termination between each state transition, and concurrent workers against PostgreSQL. Extend tests only where a gap is demonstrated.

### AUD-07 — SSRF controls require end-to-end boundary review

The outbound target parser restricts protocols/ports and non-public addresses; resolution rejects mixed public/private DNS answers and the HTTP connection uses the resolved addresses directly. HTTPS retains hostname verification.

**Assessment:** Strong application-level controls are present. This does not replace the documented production egress firewall. Review webhook and GitHub outbound paths separately, redirects, IPv4-mapped IPv6, unusual DNS answers, connection timeout behavior and every call site to ensure no alternate client bypasses the pinned connection path.

### AUD-08 — Production acceptance remains external

The existing production-readiness and acceptance documents explicitly leave hosting, secret injection, managed database configuration, ingress/network controls, off-host storage, live alert routing, production restore evidence, operator approval and post-deploy verification as target-environment requirements.

**Assessment:** Confirmed outstanding external work. These items must remain `NOT_VERIFIED` until real, release-matched evidence is recorded. A repository audit cannot close them.

## 5. Detailed audit work remaining

| Workstream | Required review | Exit evidence |
|---|---|---|
| Authentication and identity | Token lifecycle, MFA enforcement, session revocation, invitation races, password reset, account enumeration and audit data | Focused findings, regression tests for confirmed defects |
| Tenant isolation and RBAC | All routes and nested resources; owner/admin/member/viewer scope matrix; cross-tenant IDs | Route/resource matrix and cross-tenant tests |
| Database and migrations | Constraints, indexes, FK behavior, lock ordering, upgrade/downgrade safety, PostgreSQL semantics | Migration graph review and PostgreSQL tests |
| Monitoring and SSRF | DNS pinning, redirects, timeout, status classification, URL parsing and outbound call-site inventory | Call-site matrix and edge-case tests |
| Telemetry | Ingestion limits, cardinality, timestamp rules, deduplication, concurrency, pagination and query bounds | PostgreSQL concurrency and pagination tests |
| Worker and queues | Claim/lease/reclaim, retry/backoff, idempotency, stale results, shutdown and scheduling | Failure-injection tests and state-transition matrix |
| Incidents, notifications and on-call | Duplicate suppression, webhook signatures, retries, escalation races and tenant boundaries | End-to-end state and concurrency tests |
| Backups and recovery | Encryption/key separation, manifest integrity, object storage, retention deletion, restore isolation and interruption | Existing tests mapped to threat/failure scenarios; production evidence tracked separately |
| Runtime and release | Config validation, readiness, migrations, container hardening, artifact identity, SBOM/provenance and smoke checks | Workflow/code cross-check and reproducible CI evidence |
| Maintainability and warnings | Warning classification, module boundaries, dead code, duplicated invariants and API consistency | Prioritised non-functional findings; no speculative refactors |

## 6. Audit rules

1. Do not merge stale PR #23 or use its branch as the audit base.
2. Do not change production configuration, secrets, deployment infrastructure or databases during this repository audit.
3. Do not perform destructive backup/restore or migration operations against any live environment.
4. Every claimed defect must cite a source location and a reproducible test, invariant violation or concrete failure path.
5. Every remediation must add or update a regression test where practical.
6. Keep feature additions out of scope unless required to correct an evidenced defect.
7. Preserve existing production acceptance boundaries. Repository CI, synthetic tests and local rehearsals must never be represented as production acceptance.
8. No merge or production sign-off is implied by this report.

## 7. Exit criteria for Milestone 8.5

- Complete the workstream reviews listed above.
- Produce a prioritised findings register with severity, evidence, affected paths, remediation decision and verification.
- Separate confirmed defects from maintainability recommendations and external production prerequisites.
- Resolve critical/high repository defects or document a specific, justified blocker and owner.
- Ensure all remediation passes the repository's full CI and PostgreSQL-gated test suite.
- Publish a backend completion recommendation with explicit limitations and a handoff contract for frontend integration.

**Current decision:** Initial audit baseline established. Backend completion is **not signed off** pending the detailed reviews and findings register above.
