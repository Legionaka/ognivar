# Milestone 7.6 — MFA recovery and key lifecycle design

Status: design baseline; implementation and validation pending.

## Goal

Improve operational recoverability of MFA without creating a password-only or
tenant-admin bypass. The backend remains the only product surface.

## Baseline

Milestone 7.5 stores user-bound AES-256-GCM TOTP envelopes, supports one previous
key, and retains recovery-code hashes. There is no bulk re-encryption command,
automatic cleanup, or administrative reset. Users can authenticate using an
unused recovery code. Password reset retains confirmed MFA.

## Security decisions

### Account recovery

Do not add an ordinary organization-admin MFA reset. Organization roles do not
prove control of a global user account. Existing unused recovery codes remain
the self-service recovery mechanism. Losing both authenticator and recovery
codes is an explicit limitation; any future exceptional recovery requires a
separate identity-proofing and approval design before implementation.

Do not silently disable MFA, issue sessions, or allow password-only authentication
through a support path. Document the limitation and escalation process.

### Encryption-key rotation

Implement a controlled operator command for re-encrypting TOTP envelopes
without changing authenticator secrets. Require current and previous key
configuration; decrypt with the existing authenticated envelope implementation
and encrypt with the current key. Never print secrets, ciphertext, key material,
user identifiers or database URLs. Provide dry-run and apply modes, aggregate
counts, bounded batches, resumability, and nonzero exit on failures.

Use short transactions and row locks compatible with concurrent enrollment,
verification, and other rotation workers. Re-check the envelope under lock and
only replace ciphertext when it is still protected by the expected old key.
Preserve enabled state, replay counters, recovery codes, timestamps and user
ownership. Do not retire the previous key until a final verification shows no
envelopes depend on it. Pending enrollments must be included.

If old key material is compromised, re-encryption alone is not sufficient:
treat affected authenticator secrets as exposed and follow a separate
re-enrollment response. Do not claim that re-encryption restores secrecy.

### Retention

Add bounded maintenance for expired login challenges and abandoned pending
enrollments. Confirmed credentials must never be removed by cleanup. Use
explicit retention cutoffs, indexed queries as needed, deterministic ordering,
small transactions and concurrency-safe row selection. Preserve audit records.
Document retention policy and operator visibility.

## Acceptance criteria

- No tenant-admin or support endpoint can disable another user's MFA.
- Existing recovery codes remain single-use; password reset retains MFA.
- Rotation preserves authentication state and authenticator compatibility.
- Dry-run is read-only; apply is bounded and repeatable.
- Missing keys, malformed envelopes and database failures are reported without
  secret leakage; previous key retirement is blocked while old envelopes remain.
- Cleanup never deletes active challenges or confirmed credentials.
- PostgreSQL concurrency tests cover rotation versus enrollment/verification,
  multiple workers, and cleanup versus challenge use.
- Update MFA documentation, production readiness and operations runbook.
- Run Ruff, formatting, pytest and PostgreSQL integration tests in CI.
- No production secret, migration or rotation is performed by this milestone.

## Delivery sequence

1. Review existing MFA persistence, worker scheduling and operator command patterns.
2. Implement rotation primitives and operator command.
3. Implement retention maintenance and tests.
4. Update documentation and verify CI.
5. Open a PR for review; do not merge automatically.
