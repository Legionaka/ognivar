from datetime import UTC, datetime, timedelta

import pytest

from app.operational_evidence import CATEGORIES, assess


NOW = datetime(2026, 12, 31, tzinfo=UTC)


def evidence(scope="production", status="PASS"):
    return {
        "revision": "a" * 40,
        "checks": {
            name: {
                "status": status,
                "scope": scope,
                "reference": "restricted-evidence/123",
                "observed_at": NOW.isoformat(),
            }
            for name in CATEGORIES
        },
    }


def test_production_evidence_requires_review():
    report = assess(evidence(), NOW)
    assert report["decision"] == "EVIDENCE_REVIEW_REQUIRED"
    assert report["production_acceptance_granted"] is False


def test_rehearsal_never_counts_as_production():
    assert assess(evidence("local_rehearsal"), NOW)["decision"] == "NOT_VERIFIED"


def test_failure_blocks():
    assert assess(evidence(status="FAIL"), NOW)["decision"] == "BLOCKED"


def test_stale_and_future_evidence_cannot_pass():
    for delta in (timedelta(hours=73), timedelta(hours=-1)):
        assert assess(evidence(), NOW + delta)["decision"] == "NOT_VERIFIED"


def test_secret_like_reference_rejected():
    data = evidence()
    data["checks"][CATEGORIES[0]]["reference"] = "https://example.com/?token=secret"
    with pytest.raises(ValueError):
        assess(data, NOW)


def test_missing_or_extra_categories_rejected():
    data = evidence()
    del data["checks"][CATEGORIES[0]]
    with pytest.raises(ValueError):
        assess(data, NOW)


def test_empty_unverified_evidence():
    data = evidence()
    data["checks"][CATEGORIES[0]] = {
        "status": "NOT_VERIFIED",
        "scope": "not_verified",
        "reference": None,
        "observed_at": None,
    }
    assert assess(data, NOW)["decision"] == "NOT_VERIFIED"


def test_stale_failure_still_blocks():
    assert assess(evidence(status="FAIL"), NOW + timedelta(hours=73))["decision"] == "BLOCKED"


def test_local_failure_still_blocks():
    assert assess(evidence("local_rehearsal", "FAIL"), NOW)["decision"] == "BLOCKED"
