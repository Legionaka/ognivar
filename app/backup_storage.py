"""Backup storage abstraction with local filesystem and S3-compatible backends."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import os
import re
import shutil
import stat
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from app.backup_common import BackupError
from app.backup_config import BackupSettings

_ARTIFACT_NAME_RE = re.compile(r"^ognivar-backup-\d{8}T\d{6}Z-[0-9a-f]{12}\.dump$")
_MANIFEST_NAME_RE = re.compile(
    r"^(ognivar-backup-\d{8}T\d{6}Z-[0-9a-f]{12}\.dump)\.manifest\.json$"
)
_CHUNK_SIZE = 1024 * 1024


@dataclass(frozen=True)
class StorageEntry:
    name: str
    is_regular_file: bool
    is_symlink: bool
    byte_size: int | None = None


def validate_object_name(name: str, *, manifest_allowed: bool = True) -> str:
    if not isinstance(name, str) or not name:
        raise BackupError("invalid_backup_object_name", "Backup object name is invalid")
    if "\x00" in name or "/" in name or "\\" in name or name in {".", ".."} or ".." in name:
        raise BackupError("invalid_backup_object_name", "Backup object name is unsafe")
    if _ARTIFACT_NAME_RE.fullmatch(name):
        return name
    if manifest_allowed and _MANIFEST_NAME_RE.fullmatch(name):
        return name
    raise BackupError(
        "invalid_backup_object_name", "Backup object name does not match supported naming rules"
    )


def manifest_name_for(artifact_name: str) -> str:
    return f"{validate_object_name(artifact_name, manifest_allowed=False)}.manifest.json"


def _sha256_stream(handle) -> str:
    digest = hashlib.sha256()
    while True:
        block = handle.read(_CHUNK_SIZE)
        if not block:
            break
        digest.update(block)
    return digest.hexdigest()


def _file_integrity(path: Path) -> dict[str, Any]:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    size = 0
    try:
        with path.open("rb") as handle:
            while True:
                block = handle.read(_CHUNK_SIZE)
                if not block:
                    break
                size += len(block)
                sha256.update(block)
                md5.update(block)
    except OSError:
        raise BackupError(
            "backup_staging_unreadable", "Backup staging artifact could not be read"
        ) from None
    return {
        "byte_size": size,
        "sha256": sha256.hexdigest(),
        "md5": md5.hexdigest(),
    }


def _atomic_publish_local(temp_path: Path, final_path: Path) -> None:
    if final_path.is_symlink() or final_path.exists():
        raise BackupError("artifact_exists", "Refusing to overwrite an existing backup artifact")
    if os.name == "nt":
        try:
            os.rename(temp_path, final_path)
        except FileExistsError:
            raise BackupError(
                "artifact_exists", "Refusing to overwrite an existing backup artifact"
            ) from None
    else:
        try:
            os.link(temp_path, final_path)
        except FileExistsError:
            raise BackupError(
                "artifact_exists", "Refusing to overwrite an existing backup artifact"
            ) from None
        except OSError:
            raise BackupError(
                "atomic_finalize_unavailable",
                "Filesystem does not support safe atomic artifact finalization",
            ) from None
        try:
            temp_path.unlink()
        except OSError:
            try:
                final_path.unlink()
            except OSError:
                pass
            raise BackupError(
                "atomic_finalize_unavailable",
                "Filesystem could not complete atomic artifact finalization",
            ) from None
    if os.name != "nt":
        try:
            directory_fd = os.open(str(final_path.parent), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            pass


def _prepare_local_directory(directory: Path) -> Path:
    if directory.is_symlink():
        raise BackupError(
            "backup_directory_symlink_rejected", "Backup directory must not be a symlink"
        )
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError:
        raise BackupError(
            "backup_directory_unavailable", "Backup destination directory could not be created"
        ) from None
    if directory.is_symlink() or not directory.is_dir():
        raise BackupError(
            "backup_directory_unavailable", "Backup destination must be a real directory"
        )
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    return directory


def _unlink_quietly(path: Path) -> None:
    try:
        if path.is_symlink() or path.exists():
            path.unlink()
    except OSError:
        pass


class BackupStorage(ABC):
    backend_name: str

    @abstractmethod
    def target_exists(self, artifact_name: str, manifest_name: str) -> bool: ...

    @abstractmethod
    def publish_pair(
        self,
        artifact_path: Path,
        manifest_path: Path,
        artifact_name: str,
        manifest_name: str,
        *,
        expected_artifact_sha256: str,
        expected_artifact_byte_size: int,
    ) -> dict[str, Any]: ...

    @abstractmethod
    def read_manifest_bytes(self, manifest_name: str) -> bytes: ...

    @abstractmethod
    def artifact_metadata(self, artifact_name: str) -> dict[str, Any]: ...

    @abstractmethod
    def download_artifact(self, artifact_name: str, destination_path: Path) -> None: ...

    @abstractmethod
    def download_manifest(self, manifest_name: str, destination_path: Path) -> None: ...

    @abstractmethod
    def list_entries(self) -> list[StorageEntry]: ...

    @abstractmethod
    def delete_object(self, name: str) -> None: ...

    @abstractmethod
    def verify_published(
        self,
        artifact_name: str,
        manifest_name: str,
        *,
        expected_artifact_sha256: str,
        expected_artifact_byte_size: int,
    ) -> dict[str, Any]: ...

    def local_artifact_path(self, artifact_name: str) -> Path | None:
        return None

    def close(self) -> None:
        return None


class LocalBackupStorage(BackupStorage):
    backend_name = "local"

    def __init__(
        self,
        directory: str | Path,
        *,
        atomic_publish: Callable[[Path, Path], None] | None = None,
    ) -> None:
        self.directory = Path(directory)
        self._atomic_publish = atomic_publish or _atomic_publish_local

    def prepare(self) -> Path:
        return _prepare_local_directory(self.directory)

    def _safe_path(self, name: str, *, manifest_allowed: bool = True) -> Path:
        validated = validate_object_name(name, manifest_allowed=manifest_allowed)
        if self.directory.is_symlink():
            raise BackupError(
                "backup_directory_symlink_rejected", "Backup directory must not be a symlink"
            )
        root = self.directory.resolve()
        candidate = (root / validated).resolve(strict=False)
        if candidate.parent != root or candidate.name != validated:
            raise BackupError("unsafe_backup_path", "Backup path escaped the backup directory")
        return self.directory / validated

    def target_exists(self, artifact_name: str, manifest_name: str) -> bool:
        artifact = self._safe_path(artifact_name, manifest_allowed=False)
        manifest = self._safe_path(manifest_name)
        return (
            artifact.exists() or artifact.is_symlink() or manifest.exists() or manifest.is_symlink()
        )

    def publish_pair(
        self,
        artifact_path: Path,
        manifest_path: Path,
        artifact_name: str,
        manifest_name: str,
        *,
        expected_artifact_sha256: str,
        expected_artifact_byte_size: int,
    ) -> dict[str, Any]:
        if manifest_name != manifest_name_for(artifact_name):
            raise BackupError(
                "invalid_backup_object_name",
                "Backup manifest name does not match the artifact name",
            )
        directory = self.prepare()
        artifact_target = self._safe_path(artifact_name, manifest_allowed=False)
        manifest_target = self._safe_path(manifest_name)
        if self.target_exists(artifact_name, manifest_name):
            raise BackupError(
                "artifact_exists", "Refusing to overwrite an existing backup artifact"
            )
        published_artifact = False
        published_manifest = False
        try:
            self._atomic_publish(artifact_path, artifact_target)
            published_artifact = True
            self._atomic_publish(manifest_path, manifest_target)
            published_manifest = True
            metadata = self.artifact_metadata(artifact_name)
            if (
                metadata["byte_size"] != expected_artifact_byte_size
                or metadata["sha256"] != expected_artifact_sha256
            ):
                raise BackupError(
                    "generated_artifact_verification_failed",
                    "Published backup artifact did not match staged integrity metadata",
                )
            return {
                "backend": self.backend_name,
                "method": "local_atomic_publish",
                "artifact_size_verified": True,
                "artifact_sha256_verified": True,
            }
        except BaseException:
            if published_manifest:
                _unlink_quietly(manifest_target)
            if published_artifact:
                _unlink_quietly(artifact_target)
            # Staging source remains until caller cleanup; do not delete it here.
            # If atomic_publish moved the temp path (Windows rename), rollback removes
            # the published copy and caller treats the operation as failed.
            _ = directory
            raise

    def read_manifest_bytes(self, manifest_name: str) -> bytes:
        path = self._safe_path(manifest_name)
        if path.is_symlink():
            raise BackupError("manifest_symlink_rejected", "Backup manifest must not be a symlink")
        try:
            if not path.is_file():
                raise BackupError("manifest_missing", "Backup manifest was not found")
            size = path.stat().st_size
            if size > 65536:
                raise BackupError("manifest_too_large", "Backup manifest exceeds the allowed size")
            return path.read_bytes()
        except OSError:
            raise BackupError("manifest_unreadable", "Backup manifest could not be read") from None

    def artifact_metadata(self, artifact_name: str) -> dict[str, Any]:
        path = self._safe_path(artifact_name, manifest_allowed=False)
        if path.is_symlink():
            raise BackupError("artifact_symlink_rejected", "Backup artifact must not be a symlink")
        try:
            if not path.is_file():
                raise BackupError("artifact_missing", "Backup artifact was not found")
        except OSError:
            raise BackupError("artifact_unreadable", "Backup artifact could not be read") from None
        return _file_integrity(path)

    def download_artifact(self, artifact_name: str, destination_path: Path) -> None:
        source = self._safe_path(artifact_name, manifest_allowed=False)
        if source.is_symlink():
            raise BackupError("artifact_symlink_rejected", "Backup artifact must not be a symlink")
        if not source.is_file():
            raise BackupError("artifact_missing", "Backup artifact was not found")
        self._copy_private(source, destination_path)

    def download_manifest(self, manifest_name: str, destination_path: Path) -> None:
        source = self._safe_path(manifest_name)
        if source.is_symlink():
            raise BackupError("manifest_symlink_rejected", "Backup manifest must not be a symlink")
        if not source.is_file():
            raise BackupError("manifest_missing", "Backup manifest was not found")
        self._copy_private(source, destination_path)

    def _copy_private(self, source: Path, destination: Path) -> None:
        if destination.is_symlink() or destination.exists():
            raise BackupError("artifact_exists", "Refusing to overwrite a downloaded backup file")
        try:
            descriptor = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except OSError:
            raise BackupError(
                "temp_file_unavailable", "Could not create a private downloaded backup file"
            ) from None
        try:
            with os.fdopen(descriptor, "wb") as output_handle, source.open("rb") as input_handle:
                shutil.copyfileobj(input_handle, output_handle, length=_CHUNK_SIZE)
                output_handle.flush()
                os.fsync(output_handle.fileno())
            os.chmod(destination, 0o600)
        except OSError:
            _unlink_quietly(destination)
            raise BackupError(
                "artifact_unreadable", "Backup artifact could not be copied from storage"
            ) from None
        except BaseException:
            _unlink_quietly(destination)
            raise

    def list_entries(self) -> list[StorageEntry]:
        if self.directory.is_symlink():
            raise BackupError(
                "backup_directory_symlink_rejected", "Backup directory must not be a symlink"
            )
        try:
            if not self.directory.exists() or not self.directory.is_dir():
                raise BackupError(
                    "backup_directory_unavailable",
                    "Backup directory does not exist or is not a directory",
                )
            entries: list[StorageEntry] = []
            for entry in os.scandir(self.directory):
                try:
                    info = entry.stat(follow_symlinks=False)
                    is_symlink = stat.S_ISLNK(info.st_mode)
                    is_regular = stat.S_ISREG(info.st_mode)
                    size = info.st_size if is_regular else None
                except OSError:
                    is_symlink = entry.is_symlink()
                    is_regular = False
                    size = None
                entries.append(
                    StorageEntry(
                        name=entry.name,
                        is_regular_file=is_regular,
                        is_symlink=is_symlink,
                        byte_size=size,
                    )
                )
            return entries
        except OSError:
            raise BackupError(
                "backup_directory_unavailable", "Backup directory could not be read"
            ) from None

    def delete_object(self, name: str) -> None:
        path = self._safe_path(name)
        if path.is_symlink():
            raise BackupError("unsafe_backup_path", "Retention refused to delete a symlink")
        root = self.directory.resolve()
        if path.resolve().parent != root:
            raise BackupError("unsafe_backup_path", "Retention refused an unsafe backup path")
        try:
            if not path.is_file():
                raise BackupError("retention_delete_failed", "Backup object is missing")
            path.unlink()
        except OSError:
            raise BackupError("retention_delete_failed", "Could not delete backup object") from None

    def verify_published(
        self,
        artifact_name: str,
        manifest_name: str,
        *,
        expected_artifact_sha256: str,
        expected_artifact_byte_size: int,
    ) -> dict[str, Any]:
        metadata = self.artifact_metadata(artifact_name)
        manifest_path = self._safe_path(manifest_name)
        manifest_ok = manifest_path.is_file() and not manifest_path.is_symlink()
        return {
            "backend": self.backend_name,
            "method": "local_artifact_hash",
            "artifact_size_verified": metadata["byte_size"] == expected_artifact_byte_size,
            "artifact_sha256_verified": metadata["sha256"] == expected_artifact_sha256,
            "manifest_present": manifest_ok,
            "valid": bool(
                metadata["byte_size"] == expected_artifact_byte_size
                and metadata["sha256"] == expected_artifact_sha256
                and manifest_ok
            ),
        }

    def local_artifact_path(self, artifact_name: str) -> Path | None:
        return self._safe_path(artifact_name, manifest_allowed=False)


class S3CompatibleStorage(BackupStorage):
    """Minimal S3-compatible path-style client using SigV4 and no external SDK."""

    backend_name = "s3"

    def __init__(
        self,
        settings: BackupSettings,
        *,
        transport: Callable[
            [str, str, dict[str, str], bytes | None],
            tuple[int, dict[str, str], bytes],
        ]
        | None = None,
    ) -> None:
        self.endpoint = settings.s3_endpoint
        parsed = urlsplit(self.endpoint)
        self.host = parsed.hostname or ""
        self.port = parsed.port or 443
        self.host_header = self.host if self.port == 443 else f"{self.host}:{self.port}"
        self.endpoint_prefix = parsed.path.rstrip("/")
        self.bucket = settings.s3_bucket
        self.region = settings.s3_region
        self.prefix = settings.s3_prefix.strip("/")
        self.access_key = settings.s3_access_key
        self.secret_key = settings.s3_secret_key
        self.session_token = settings.s3_session_token
        self.timeout_seconds = settings.s3_timeout_seconds
        self._transport = transport

    @property
    def _object_prefix(self) -> str:
        return f"{self.prefix}/" if self.prefix else ""

    def _object_key(self, name: str) -> str:
        return f"{self._object_prefix}{name}"

    def _base_path(self) -> str:
        prefix = self.endpoint_prefix
        return f"{prefix}/{quote(self.bucket, safe='')}"

    def _encoded_key_path(self, key: str) -> str:
        encoded = "/".join(quote(segment, safe="-_.~") for segment in key.split("/"))
        return f"{self._base_path()}/{encoded}"

    def _canonical_query(self, query: dict[str, str] | None) -> str:
        if not query:
            return ""
        encoded = [
            (quote(str(key), safe="-_.~"), quote(str(value), safe="-_.~"))
            for key, value in query.items()
        ]
        return "&".join(f"{key}={value}" for key, value in sorted(encoded))

    def _sign_request(
        self,
        method: str,
        path: str,
        query: dict[str, str] | None,
        payload_sha256: str,
        headers: dict[str, str],
    ) -> dict[str, str]:
        now = datetime.now(UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        host_value = self.host_header
        canonical_headers_map = {
            "host": host_value,
            "x-amz-content-sha256": payload_sha256,
            "x-amz-date": amz_date,
        }
        if self.session_token:
            canonical_headers_map["x-amz-security-token"] = self.session_token
        sorted_names = sorted(canonical_headers_map)
        canonical_headers = "".join(
            f"{name}:{canonical_headers_map[name].strip()}\n" for name in sorted_names
        )
        signed_headers = ";".join(sorted_names)
        canonical_query = self._canonical_query(query)
        canonical_request = "\n".join(
            [
                method,
                path,
                canonical_query,
                canonical_headers,
                signed_headers,
                payload_sha256,
            ]
        )
        credential_scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )

        def _hmac(key: bytes, message: str) -> bytes:
            return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()

        signing_key = _hmac(
            _hmac(
                _hmac(
                    _hmac(("AWS4" + self.secret_key).encode("utf-8"), date_stamp),
                    self.region,
                ),
                "s3",
            ),
            "aws4_request",
        )
        signature = hmac.new(
            signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        request_headers = {
            **headers,
            "Host": host_value,
            "x-amz-content-sha256": payload_sha256,
            "x-amz-date": amz_date,
            "Authorization": (
                "AWS4-HMAC-SHA256 "
                f"Credential={self.access_key}/{credential_scope}, "
                f"SignedHeaders={signed_headers}, Signature={signature}"
            ),
        }
        if self.session_token:
            request_headers["x-amz-security-token"] = self.session_token
        return request_headers

    def _request(
        self,
        method: str,
        *,
        object_name: str | None = None,
        query: dict[str, str] | None = None,
        body_path: Path | None = None,
        payload_sha256: str | None = None,
        extra_headers: dict[str, str] | None = None,
        max_response_bytes: int = 8 * 1024 * 1024,
    ) -> tuple[int, dict[str, str], bytes]:
        if object_name is not None:
            key = self._object_key(validate_object_name(object_name))
            path = self._encoded_key_path(key)
        else:
            path = self._base_path()
        canonical_query = self._canonical_query(query)
        request_target = f"{path}?{canonical_query}" if canonical_query else path
        if payload_sha256 is None:
            if body_path is None:
                payload_sha256 = hashlib.sha256(b"").hexdigest()
            else:
                payload_sha256 = _file_integrity(body_path)["sha256"]
        headers: dict[str, str] = {}
        if body_path is not None:
            try:
                headers["Content-Length"] = str(body_path.stat().st_size)
            except OSError:
                raise BackupError(
                    "backup_staging_unreadable", "Backup staging file could not be read"
                ) from None
        if extra_headers:
            headers.update(extra_headers)
        signed_headers = self._sign_request(method, path, query, payload_sha256, headers)
        body_bytes: bytes | None = None
        if self._transport is not None:
            if body_path is not None:
                try:
                    body_bytes = body_path.read_bytes()
                except OSError:
                    raise BackupError(
                        "backup_staging_unreadable", "Backup staging file could not be read"
                    ) from None
            try:
                status, response_headers, response_body = self._transport(
                    method, request_target, signed_headers, body_bytes
                )
            except BackupError:
                raise
            except Exception as exc:  # noqa: BLE001 - transport errors are sanitized
                raise BackupError(
                    "backup_storage_unavailable",
                    "Object storage request failed",
                    details={"error_type": type(exc).__name__},
                ) from None
            normalized_headers = {
                str(key).lower(): str(value) for key, value in response_headers.items()
            }
            return status, normalized_headers, response_body[:max_response_bytes]

        connection = None
        try:
            connection = http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout_seconds
            )
            connection.putrequest(method, request_target, skip_host=True)
            for key, value in signed_headers.items():
                connection.putheader(key, value)
            connection.putheader("Connection", "close")
            connection.endheaders()
            if body_path is not None:
                with body_path.open("rb") as handle:
                    while True:
                        block = handle.read(_CHUNK_SIZE)
                        if not block:
                            break
                        connection.send(block)
            response = connection.getresponse()
            response_headers = {key.lower(): value for key, value in response.getheaders()}
            response_body = response.read(max_response_bytes)
            return response.status, response_headers, response_body
        except BackupError:
            raise
        except Exception as exc:  # noqa: BLE001 - network errors are sanitized
            raise BackupError(
                "backup_storage_unavailable",
                "Object storage request failed",
                details={"error_type": type(exc).__name__},
            ) from None
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:  # noqa: BLE001
                    pass

    def _raise_for_status(self, status: int, operation: str) -> None:
        if 200 <= status < 300:
            return
        if status in {401, 403}:
            raise BackupError(
                "backup_storage_access_denied",
                f"Object storage rejected the {operation} request",
                details={"http_status": status},
            )
        if status == 404:
            raise BackupError(
                "backup_storage_object_missing",
                f"Object storage reported the {operation} object was not found",
                details={"http_status": status},
            )
        if status >= 500:
            raise BackupError(
                "backup_storage_unavailable",
                f"Object storage failed during {operation}",
                details={"http_status": status},
            )
        raise BackupError(
            "backup_storage_request_failed",
            f"Object storage rejected the {operation} request",
            details={"http_status": status},
        )

    def target_exists(self, artifact_name: str, manifest_name: str) -> bool:
        for name in (artifact_name, manifest_name):
            status, _headers, _body = self._request("HEAD", object_name=name)
            if status == 200:
                return True
            if status != 404:
                self._raise_for_status(status, "head")
        return False

    def publish_pair(
        self,
        artifact_path: Path,
        manifest_path: Path,
        artifact_name: str,
        manifest_name: str,
        *,
        expected_artifact_sha256: str,
        expected_artifact_byte_size: int,
    ) -> dict[str, Any]:
        if manifest_name != manifest_name_for(artifact_name):
            raise BackupError(
                "invalid_backup_object_name",
                "Backup manifest name does not match the artifact name",
            )
        artifact_integrity = _file_integrity(artifact_path)
        if (
            artifact_integrity["byte_size"] != expected_artifact_byte_size
            or artifact_integrity["sha256"] != expected_artifact_sha256
        ):
            raise BackupError(
                "generated_artifact_verification_failed",
                "Staged backup artifact changed before upload",
            )
        if self.target_exists(artifact_name, manifest_name):
            raise BackupError(
                "artifact_exists", "Refusing to overwrite an existing backup artifact"
            )
        uploaded_artifact = False
        uploaded_manifest = False
        try:
            status, _headers, _body = self._request(
                "PUT",
                object_name=artifact_name,
                body_path=artifact_path,
                payload_sha256=artifact_integrity["sha256"],
            )
            self._raise_for_status(status, "upload")
            uploaded_artifact = True
            manifest_integrity = _file_integrity(manifest_path)
            status, _headers, _body = self._request(
                "PUT",
                object_name=manifest_name,
                body_path=manifest_path,
                payload_sha256=manifest_integrity["sha256"],
            )
            self._raise_for_status(status, "manifest upload")
            uploaded_manifest = True
            verification = self.verify_published(
                artifact_name,
                manifest_name,
                expected_artifact_sha256=expected_artifact_sha256,
                expected_artifact_byte_size=expected_artifact_byte_size,
                expected_manifest_byte_size=manifest_integrity["byte_size"],
                expected_manifest_md5=manifest_integrity["md5"],
                expected_artifact_md5=artifact_integrity["md5"],
            )
            if not verification["valid"]:
                raise BackupError(
                    "backup_upload_verification_failed",
                    "Uploaded backup objects failed storage metadata verification",
                )
            return {
                "backend": self.backend_name,
                "method": verification["method"],
                "artifact_size_verified": verification["artifact_size_verified"],
                "artifact_sha256_verified": verification["artifact_sha256_verified"],
                "checksum_verified": verification["checksum_verified"],
                "manifest_size_verified": verification["manifest_size_verified"],
            }
        except BaseException:
            if uploaded_manifest:
                try:
                    self.delete_object(manifest_name)
                except Exception:  # noqa: BLE001
                    pass
            if uploaded_artifact:
                try:
                    self.delete_object(artifact_name)
                except Exception:  # noqa: BLE001
                    pass
            raise

    def read_manifest_bytes(self, manifest_name: str) -> bytes:
        status, headers, body = self._request(
            "GET", object_name=manifest_name, max_response_bytes=65537
        )
        self._raise_for_status(status, "manifest read")
        length_header = headers.get("content-length")
        if length_header is not None:
            try:
                if int(length_header) > 65536:
                    raise BackupError(
                        "manifest_too_large", "Backup manifest exceeds the allowed size"
                    )
            except ValueError:
                raise BackupError(
                    "manifest_unreadable", "Backup manifest response was malformed"
                ) from None
        if len(body) > 65536:
            raise BackupError("manifest_too_large", "Backup manifest exceeds the allowed size")
        return body

    def artifact_metadata(self, artifact_name: str) -> dict[str, Any]:
        handle = _S3StreamBody(self, artifact_name)
        try:
            return handle.metadata()
        finally:
            handle.close()

    def download_artifact(self, artifact_name: str, destination_path: Path) -> None:
        stream = _S3StreamBody(self, artifact_name)
        try:
            stream.write_to(destination_path)
        finally:
            stream.close()

    def download_manifest(self, manifest_name: str, destination_path: Path) -> None:
        body = self.read_manifest_bytes(manifest_name)
        if destination_path.is_symlink() or destination_path.exists():
            raise BackupError("artifact_exists", "Refusing to overwrite a downloaded backup file")
        descriptor = None
        try:
            descriptor = os.open(destination_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = None
                handle.write(body)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(destination_path, 0o600)
        except OSError:
            if descriptor is not None:
                os.close(descriptor)
            _unlink_quietly(destination_path)
            raise BackupError(
                "temp_file_unavailable", "Could not write downloaded backup manifest"
            ) from None
        except BaseException:
            if descriptor is not None:
                os.close(descriptor)
            _unlink_quietly(destination_path)
            raise

    def list_entries(self) -> list[StorageEntry]:
        entries: list[StorageEntry] = []
        continuation: str | None = None
        for _page in range(100):
            query: dict[str, str] = {
                "list-type": "2",
                "prefix": self._object_prefix,
                "max-keys": "1000",
            }
            if continuation:
                query["continuation-token"] = continuation
            status, _headers, body = self._request(
                "GET", query=query, max_response_bytes=16 * 1024 * 1024
            )
            self._raise_for_status(status, "list")
            try:
                root = ET.fromstring(body)
            except ET.ParseError:
                raise BackupError(
                    "backup_storage_response_invalid",
                    "Object storage returned an invalid list response",
                ) from None
            namespace = ""
            if root.tag.startswith("{"):
                namespace = root.tag.split("}", 1)[0][1:]

            def _tag(name: str, namespace: str = namespace) -> str:
                return f"{{{namespace}}}{name}" if namespace else name

            truncated = (root.findtext(_tag("IsTruncated")) or "").lower() == "true"
            next_token = root.findtext(_tag("NextContinuationToken"))
            for contents in root.findall(_tag("Contents")):
                full_key = contents.findtext(_tag("Key")) or ""
                if not full_key.startswith(self._object_prefix):
                    continue
                name = full_key[len(self._object_prefix) :]
                size_text = contents.findtext(_tag("Size"))
                try:
                    size = int(size_text) if size_text is not None else None
                except ValueError:
                    size = None
                entries.append(
                    StorageEntry(
                        name=name,
                        is_regular_file=True,
                        is_symlink=False,
                        byte_size=size,
                    )
                )
            if not truncated:
                return entries
            if not next_token or next_token == continuation:
                raise BackupError(
                    "backup_storage_response_invalid",
                    "Object storage list pagination did not advance",
                )
            continuation = next_token
        raise BackupError(
            "backup_storage_list_too_large",
            "Object storage listing exceeded the supported page limit",
        )

    def delete_object(self, name: str) -> None:
        status, _headers, _body = self._request("DELETE", object_name=name)
        if status == 404:
            raise BackupError(
                "retention_delete_failed",
                "Backup object was not found during deletion",
                details={"http_status": status},
            )
        if status not in {200, 204}:
            self._raise_for_status(status, "delete")

    def verify_published(
        self,
        artifact_name: str,
        manifest_name: str,
        *,
        expected_artifact_sha256: str,
        expected_artifact_byte_size: int,
        expected_manifest_byte_size: int | None = None,
        expected_manifest_md5: str | None = None,
        expected_artifact_md5: str | None = None,
    ) -> dict[str, Any]:
        artifact_status, artifact_headers, _ = self._request("HEAD", object_name=artifact_name)
        manifest_status, manifest_headers, _ = self._request("HEAD", object_name=manifest_name)
        if artifact_status == 404 or manifest_status == 404:
            return {
                "backend": self.backend_name,
                "method": "head_object_metadata",
                "artifact_size_verified": False,
                "artifact_sha256_verified": False,
                "checksum_verified": False,
                "manifest_size_verified": False,
                "manifest_present": False,
                "valid": False,
            }
        self._raise_for_status(artifact_status, "verification head")
        self._raise_for_status(manifest_status, "verification head")
        artifact_size = _parse_content_length(artifact_headers)
        manifest_size = _parse_content_length(manifest_headers)
        artifact_size_ok = artifact_size == expected_artifact_byte_size
        manifest_size_ok = (
            manifest_size == expected_manifest_byte_size
            if expected_manifest_byte_size is not None
            else manifest_size is not None and manifest_size > 0
        )
        expected_artifact_sha = (
            expected_artifact_sha256.strip().lower()
            if isinstance(expected_artifact_sha256, str)
            else ""
        )
        expected_artifact_md5_normalized = (
            expected_artifact_md5.strip().lower()
            if isinstance(expected_artifact_md5, str) and expected_artifact_md5
            else ""
        )
        expected_manifest_md5_normalized = (
            expected_manifest_md5.strip().lower()
            if isinstance(expected_manifest_md5, str) and expected_manifest_md5
            else ""
        )
        method = "head_object_metadata"
        checksum_verified = False
        artifact_sha256_verified = False
        artifact_content_verified = False
        content_mismatch = False
        artifact_etag = artifact_headers.get("etag", "").strip('"').lower()
        manifest_etag = manifest_headers.get("etag", "").strip('"').lower()
        checksum_header_artifact = artifact_headers.get("x-amz-checksum-sha256")
        if checksum_header_artifact is not None:
            expected_b64 = ""
            if re.fullmatch(r"[0-9a-f]{64}", expected_artifact_sha):
                expected_b64 = base64.b64encode(bytes.fromhex(expected_artifact_sha)).decode(
                    "ascii"
                )
            if expected_b64 and hmac.compare_digest(checksum_header_artifact.strip(), expected_b64):
                checksum_verified = True
                artifact_sha256_verified = True
                artifact_content_verified = True
            else:
                content_mismatch = True
        if expected_artifact_md5_normalized:
            if re.fullmatch(r"[0-9a-f]{32}", artifact_etag):
                if hmac.compare_digest(artifact_etag, expected_artifact_md5_normalized):
                    checksum_verified = True
                    artifact_content_verified = True
                else:
                    content_mismatch = True
        manifest_checksum_ok = True
        if expected_manifest_md5_normalized:
            if re.fullmatch(r"[0-9a-f]{32}", manifest_etag):
                manifest_checksum_ok = hmac.compare_digest(
                    manifest_etag, expected_manifest_md5_normalized
                )
            else:
                manifest_body = self.read_manifest_bytes(manifest_name)
                actual_manifest_md5 = hashlib.md5(manifest_body, usedforsecurity=False).hexdigest()
                manifest_checksum_ok = hmac.compare_digest(
                    actual_manifest_md5, expected_manifest_md5_normalized
                )
                method = "head_object_metadata_with_readback"
        if artifact_size_ok and not artifact_content_verified and not content_mismatch:
            metadata = self.artifact_metadata(artifact_name)
            readback_size_ok = metadata["byte_size"] == expected_artifact_byte_size
            readback_sha_ok = bool(expected_artifact_sha) and hmac.compare_digest(
                metadata["sha256"], expected_artifact_sha
            )
            readback_md5_ok = (
                hmac.compare_digest(metadata["md5"], expected_artifact_md5_normalized)
                if expected_artifact_md5_normalized
                else True
            )
            method = "head_object_metadata_with_readback"
            if readback_size_ok and readback_sha_ok and readback_md5_ok:
                checksum_verified = True
                artifact_sha256_verified = True
                artifact_content_verified = True
            else:
                content_mismatch = True
            artifact_size_ok = artifact_size_ok and readback_size_ok
        return {
            "backend": self.backend_name,
            "method": method,
            "artifact_size_verified": artifact_size_ok,
            "artifact_sha256_verified": bool(artifact_sha256_verified and not content_mismatch),
            "checksum_verified": bool(checksum_verified and not content_mismatch),
            "manifest_size_verified": manifest_size_ok,
            "manifest_present": True,
            "manifest_checksum_ok": manifest_checksum_ok,
            "valid": bool(
                artifact_size_ok
                and manifest_size_ok
                and manifest_checksum_ok
                and artifact_content_verified
                and not content_mismatch
            ),
        }


def _parse_content_length(headers: dict[str, str]) -> int | None:
    value = headers.get("content-length")
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


class _S3StreamBody:
    """Stream a single S3 object response without buffering the full artifact."""

    def __init__(self, storage: S3CompatibleStorage, object_name: str) -> None:
        self._storage = storage
        self._object_name = object_name
        self._connection: http.client.HTTPSConnection | None = None
        self._response: http.client.HTTPResponse | None = None

    def _open(self) -> tuple[Any, dict[str, str], bool]:
        storage = self._storage
        key = storage._object_key(validate_object_name(self._object_name))
        path = storage._encoded_key_path(key)
        payload_hash = hashlib.sha256(b"").hexdigest()
        headers = storage._sign_request("GET", path, None, payload_hash, {})
        if storage._transport is not None:
            try:
                status, response_headers, body = storage._transport("GET", path, headers, None)
            except BackupError:
                raise
            except Exception as exc:  # noqa: BLE001 - transport errors are sanitized
                raise BackupError(
                    "backup_storage_unavailable",
                    "Object storage request failed",
                    details={"error_type": type(exc).__name__},
                ) from None
            storage._raise_for_status(status, "download")
            normalized = {str(name).lower(): str(value) for name, value in response_headers.items()}
            return body, normalized, True
        connection = http.client.HTTPSConnection(
            storage.host, storage.port, timeout=storage.timeout_seconds
        )
        self._connection = connection
        connection.putrequest("GET", path, skip_host=True)
        for header_name, header_value in headers.items():
            connection.putheader(header_name, header_value)
        connection.putheader("Connection", "close")
        connection.endheaders()
        response = connection.getresponse()
        response_headers = {name.lower(): value for name, value in response.getheaders()}
        self._response = response
        storage._raise_for_status(response.status, "download")
        return response, response_headers, False

    @staticmethod
    def _iter_blocks(response: Any, buffered: bool):
        if buffered:
            for offset in range(0, len(response), _CHUNK_SIZE):
                yield response[offset : offset + _CHUNK_SIZE]
            return
        while True:
            block = response.read(_CHUNK_SIZE)
            if not block:
                break
            yield block

    def metadata(self) -> dict[str, Any]:
        response, headers, buffered = self._open()
        sha256 = hashlib.sha256()
        md5 = hashlib.md5(usedforsecurity=False)
        size = 0
        for block in self._iter_blocks(response, buffered):
            sha256.update(block)
            md5.update(block)
            size += len(block)
        expected_length = _parse_content_length(headers)
        if expected_length is not None and expected_length != size:
            raise BackupError(
                "backup_storage_transfer_failed",
                "Downloaded backup object size did not match storage metadata",
            )
        return {
            "byte_size": size,
            "sha256": sha256.hexdigest(),
            "md5": md5.hexdigest(),
        }

    def write_to(self, destination: Path) -> None:
        if destination.is_symlink() or destination.exists():
            raise BackupError("artifact_exists", "Refusing to overwrite a downloaded backup file")
        response, headers, buffered = self._open()
        expected_length = _parse_content_length(headers)
        try:
            descriptor = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except OSError:
            raise BackupError(
                "temp_file_unavailable", "Could not create a private downloaded backup file"
            ) from None
        digest = hashlib.sha256()
        size = 0
        try:
            with os.fdopen(descriptor, "wb") as handle:
                for block in self._iter_blocks(response, buffered):
                    digest.update(block)
                    size += len(block)
                    handle.write(block)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(destination, 0o600)
        except OSError:
            _unlink_quietly(destination)
            raise BackupError(
                "backup_storage_transfer_failed",
                "Backup artifact could not be downloaded from object storage",
            ) from None
        except BaseException:
            _unlink_quietly(destination)
            raise
        if expected_length is not None and expected_length != size:
            _unlink_quietly(destination)
            raise BackupError(
                "backup_storage_transfer_failed",
                "Downloaded backup object size did not match storage metadata",
            )
        self.downloaded_sha256 = digest.hexdigest()

    def close(self) -> None:
        if self._response is not None:
            try:
                self._response.close()
            except Exception:  # noqa: BLE001
                pass
            self._response = None
        if self._connection is not None:
            try:
                self._connection.close()
            except Exception:  # noqa: BLE001
                pass
            self._connection = None


def build_backup_storage(settings: BackupSettings) -> BackupStorage:
    if settings.storage_backend == "local":
        return LocalBackupStorage(settings.backup_dir)
    if settings.storage_backend == "s3":
        return S3CompatibleStorage(settings)
    raise BackupError("invalid_backup_configuration", "Unsupported backup storage backend")
