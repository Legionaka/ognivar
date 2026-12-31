"""Validate sanitized operator evidence; never contact production or grant acceptance."""

import argparse
import json
import re
from datetime import UTC, datetime
from pathlib import Path

CATEGORIES = ("off_host_backup", "backup_integrity", "isolated_restore", "alert_delivery")
SCOPES = {"production", "local_rehearsal", "not_verified"}
STATUSES = {"PASS", "FAIL", "NOT_VERIFIED"}
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}")
SHA = re.compile(r"[0-9a-f]{40}")


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("timestamp required")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timezone required")
    return dt.astimezone(UTC)


def assess(data, now, max_age_hours=72):
    if not isinstance(data, dict) or set(data) != {"revision", "checks"}:
        raise ValueError("invalid evidence schema")
    revision = data["revision"]
    checks = data["checks"]
    if not isinstance(revision, str) or not SHA.fullmatch(revision):
        raise ValueError("invalid revision")
    if not isinstance(checks, dict) or set(checks) != set(CATEGORIES):
        raise ValueError("exactly four evidence categories required")
    results = {}
    for name in CATEGORIES:
        item = checks[name]
        required_keys = {"status", "scope", "reference", "observed_at"}
        if not isinstance(item, dict) or set(item) != required_keys:
            raise ValueError("invalid check schema")
        status, scope = item["status"], item["scope"]
        if status not in STATUSES or scope not in SCOPES:
            raise ValueError("invalid status or scope")
        if scope == "not_verified":
            if (
                status != "NOT_VERIFIED"
                or item["reference"] is not None
                or item["observed_at"] is not None
            ):
                raise ValueError("unverified evidence must be empty")
        else:
            ref = item["reference"]
            if not isinstance(ref, str) or not REF.fullmatch(ref) or ".." in ref.split("/"):
                raise ValueError("invalid sanitized evidence reference")
            age = (now - timestamp(item["observed_at"])).total_seconds()
            if status != "FAIL" and (age < 0 or age > max_age_hours * 3600):
                status = "NOT_VERIFIED"
        results[name] = (
            status if scope == "production" else ("FAIL" if status == "FAIL" else "NOT_VERIFIED")
        )
    if "FAIL" in results.values():
        decision = "BLOCKED"
    elif all(v == "PASS" for v in results.values()):
        decision = "EVIDENCE_REVIEW_REQUIRED"
    else:
        decision = "NOT_VERIFIED"
    return {
        "revision": revision,
        "checks": results,
        "decision": decision,
        "production_acceptance_granted": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    try:
        data = json.loads(args.evidence.read_text(encoding="utf-8"))
        report = assess(data, datetime.now(UTC))
    except (OSError, ValueError, TypeError) as exc:
        print(
            json.dumps(
                {
                    "decision": "INVALID_EVIDENCE",
                    "error": str(exc),
                    "production_acceptance_granted": False,
                }
            )
        )
        return 2
    print(json.dumps(report, sort_keys=True))
    return {"BLOCKED": 1, "NOT_VERIFIED": 3, "EVIDENCE_REVIEW_REQUIRED": 0}[report["decision"]]


if __name__ == "__main__":
    raise SystemExit(main())
