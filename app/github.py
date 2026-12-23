import base64
import hashlib
import hmac
import re
from datetime import UTC, datetime
from typing import Any

from app.config import get_settings

MAX_GITHUB_WEBHOOK_BYTES = 1_048_576
GITHUB_DEPLOYMENT_STATES = frozenset(
    {"queued", "pending", "in_progress", "success", "failure", "error", "inactive"}
)
_REPOSITORY_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_SHA_PATTERN = re.compile(r"^[0-9a-fA-F]{7,64}$")


def normalize_repository(value: str) -> str:
    cleaned = value.strip()
    if not _REPOSITORY_PATTERN.fullmatch(cleaned):
        raise ValueError("Repository must use the owner/repository format")
    return cleaned.casefold()


def derive_github_webhook_secret(integration_id: str) -> str:
    """Derive a stable per-integration secret without storing it in the database."""
    master_key = get_settings().ognivar_github_integration_key
    if len(master_key.encode("utf-8")) < 32:
        raise ValueError("GitHub integration signing is not configured with a strong key")
    material = f"ognivar-github-integration-v1:{integration_id}".encode("utf-8")
    digest = hmac.new(master_key.encode("utf-8"), material, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def verify_github_signature(secret: str, signature: str, body: bytes) -> bool:
    if not re.fullmatch(r"sha256=[0-9a-f]{64}", signature):
        return False
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"sha256={digest}", signature)


def _parse_github_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed


def _bounded_string(value: Any, maximum: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > maximum:
        raise ValueError("A GitHub deployment field exceeds its maximum length")
    return cleaned


def extract_deployment_event(event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Extract a bounded deployment projection from a verified GitHub webhook."""
    if event_type not in {"deployment", "deployment_status"}:
        raise ValueError("Unsupported GitHub event type")

    repository = payload.get("repository")
    if not isinstance(repository, dict):
        raise ValueError("GitHub payload is missing repository metadata")
    repository_name = normalize_repository(str(repository.get("full_name", "")))

    deployment = payload.get("deployment")
    if not isinstance(deployment, dict):
        raise ValueError("GitHub payload is missing deployment metadata")
    raw_deployment_id = deployment.get("id")
    if isinstance(raw_deployment_id, bool) or not str(raw_deployment_id or "").isdigit():
        raise ValueError("GitHub deployment ID is invalid")
    deployment_id = str(raw_deployment_id)
    if int(deployment_id) <= 0 or len(deployment_id) > 64:
        raise ValueError("GitHub deployment ID is invalid")

    sha = _bounded_string(deployment.get("sha"), 64)
    if sha is not None and not _SHA_PATTERN.fullmatch(sha):
        raise ValueError("GitHub deployment commit SHA is invalid")

    creator = deployment.get("creator")
    creator_name = (
        _bounded_string(creator.get("login"), 120) if isinstance(creator, dict) else None
    )
    state = "pending"
    target_url = None
    environment_url = None
    status_description = None
    event_description = _bounded_string(deployment.get("description"), 500)
    status_updated_at = None

    if event_type == "deployment_status":
        deployment_status = payload.get("deployment_status")
        if not isinstance(deployment_status, dict):
            raise ValueError("GitHub payload is missing deployment status metadata")
        state_value = deployment_status.get("state")
        if not isinstance(state_value, str) or state_value not in GITHUB_DEPLOYMENT_STATES:
            raise ValueError("GitHub deployment state is invalid")
        state = state_value
        target_url = _bounded_string(deployment_status.get("target_url"), 2048)
        environment_url = _bounded_string(deployment_status.get("environment_url"), 2048)
        status_description = _bounded_string(deployment_status.get("description"), 500)
        if status_description is not None:
            event_description = status_description
        status_updated_at = deployment_status.get("updated_at")

    return {
        "github_deployment_id": deployment_id,
        "repository": repository_name,
        "sha": sha,
        "ref": _bounded_string(deployment.get("ref"), 255),
        "environment": _bounded_string(deployment.get("environment"), 120),
        "task": _bounded_string(deployment.get("task"), 120),
        "description": _bounded_string(deployment.get("description"), 500),
        "creator": creator_name,
        "state": state,
        "target_url": target_url,
        "environment_url": environment_url,
        "status_description": status_description,
        "event_description": event_description,
        "github_created_at": _parse_github_datetime(deployment.get("created_at")),
        "github_updated_at": _parse_github_datetime(
            status_updated_at if status_updated_at is not None else deployment.get("updated_at")
        ),
    }
