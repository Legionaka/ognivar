"""Shared error types and exit codes for operator backup tooling."""

from __future__ import annotations

from typing import Any

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_VERIFY_FAILED = 2
EXIT_UNSAFE_TARGET = 3
EXIT_RESTORE_FAILED = 4
EXIT_VALIDATION_FAILED = 5
EXIT_INTERRUPTED = 130


class BackupError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        exit_code: int = EXIT_ERROR,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "details": self.details,
            }
        }


class ToolExecutionError(BackupError):
    pass
