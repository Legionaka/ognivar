"""Release identity and version traceability without requiring a .git directory."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

APP_VERSION = "0.3.0"
UNAVAILABLE = "unavailable"
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_REVISION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$")
_RELEASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")


def read_git_revision(root: Path | None = None) -> str | None:
    """Read a commit SHA from a repository checkout, returning None when unavailable."""
    repository_root = root or Path(__file__).resolve().parent.parent
    git_dir = repository_root / ".git"
    try:
        if git_dir.is_file():
            git_dir_text = git_dir.read_text(encoding="utf-8").strip()
            if git_dir_text.startswith("gitdir:"):
                git_dir = (repository_root / git_dir_text.split(":", 1)[1].strip()).resolve()
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref:"):
            ref_name = head.split(":", 1)[1].strip()
            ref_path = git_dir / ref_name
            if ref_path.is_file():
                candidate = ref_path.read_text(encoding="utf-8").strip()
                if _GIT_SHA_RE.fullmatch(candidate):
                    return candidate
            packed_refs = git_dir / "packed-refs"
            if packed_refs.is_file():
                for line in packed_refs.read_text(encoding="utf-8").splitlines():
                    parts = line.strip().split()
                    if len(parts) == 2 and parts[1] == ref_name and _GIT_SHA_RE.fullmatch(parts[0]):
                        return parts[0]
        elif _GIT_SHA_RE.fullmatch(head):
            return head
    except OSError:
        return None
    return None


def _validated_env(name: str, pattern: re.Pattern[str], default: str = "") -> str:
    value = os.getenv(name, default).strip()
    if not value:
        return ""
    if not pattern.fullmatch(value):
        raise ValueError(f"{name} must be a safe identifier of at most 128 characters")
    return value


def _validate_version(value: str) -> str:
    if not value:
        return APP_VERSION
    if not _VERSION_RE.fullmatch(value):
        raise ValueError("OGNIVAR_APP_VERSION must be a safe version identifier")
    return value


def _validate_revision_env(value: str) -> str:
    if not value:
        return ""
    if not _REVISION_RE.fullmatch(value):
        raise ValueError("OGNIVAR_APP_REVISION must be a safe revision identifier")
    return value


def _parse_build_timestamp(raw_value: str) -> str:
    if not raw_value:
        return UNAVAILABLE
    try:
        parsed = datetime.fromisoformat(raw_value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("OGNIVAR_BUILD_TIMESTAMP must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError("OGNIVAR_BUILD_TIMESTAMP must include a timezone offset")
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def resolve_git_revision() -> str | None:
    """Return an explicit OGNIVAR_APP_REVISION or a repository commit SHA when present."""
    env_value = _validate_revision_env(os.getenv("OGNIVAR_APP_REVISION", "").strip())
    if env_value:
        return env_value
    return read_git_revision()


@dataclass(frozen=True)
class ReleaseMetadata:
    app_version: str
    git_revision: str
    build_timestamp: str
    release_id: str

    def as_dict(self) -> dict[str, str]:
        return {
            "app_version": self.app_version,
            "git_revision": self.git_revision,
            "build_timestamp": self.build_timestamp,
            "release_id": self.release_id,
        }


def load_release_metadata() -> ReleaseMetadata:
    """Load deterministic release metadata, validating explicit values and sentinels."""
    version = _validate_version(os.getenv("OGNIVAR_APP_VERSION", "").strip())
    revision_env = _validate_revision_env(os.getenv("OGNIVAR_APP_REVISION", "").strip())
    revision = revision_env or read_git_revision() or UNAVAILABLE
    build_timestamp = _parse_build_timestamp(os.getenv("OGNIVAR_BUILD_TIMESTAMP", "").strip())
    release_id_env = _validated_env("OGNIVAR_RELEASE_ID", _RELEASE_ID_RE)
    if release_id_env:
        release_id = release_id_env
    elif revision != UNAVAILABLE:
        release_id = f"{version}+{revision[:12]}"
    else:
        release_id = UNAVAILABLE
    return ReleaseMetadata(
        app_version=version,
        git_revision=revision,
        build_timestamp=build_timestamp,
        release_id=release_id,
    )
