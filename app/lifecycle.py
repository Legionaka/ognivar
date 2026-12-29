"""Thread-safe application lifecycle state, readiness snapshots and graceful draining."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum


class LifecycleState(StrEnum):
    STARTING = "starting"
    READY = "ready"
    DRAINING = "draining"
    STOPPED = "stopped"
    FAILED = "failed"


@dataclass(frozen=True)
class HealthSnapshot:
    database: str = "unknown"
    schema: str = "unknown"
    checked_at: str | None = None


class LifecycleManager:
    """Process-local lifecycle transitions with bounded in-flight request accounting."""

    def __init__(self, *, role: str) -> None:
        self.role = role
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._state = LifecycleState.STARTING
        self._started_monotonic = time.monotonic()
        self._started_at = datetime.now(UTC)
        self._failure_code: str | None = None
        self._in_flight = 0
        self._health = HealthSnapshot()

    @property
    def state(self) -> LifecycleState:
        with self._lock:
            return self._state

    @property
    def failure_code(self) -> str | None:
        with self._lock:
            return self._failure_code

    @property
    def in_flight(self) -> int:
        with self._lock:
            return self._in_flight

    @property
    def is_ready(self) -> bool:
        return self.state == LifecycleState.READY

    @property
    def is_draining(self) -> bool:
        return self.state == LifecycleState.DRAINING

    def mark_ready(self) -> None:
        with self._lock:
            self._state = LifecycleState.READY
            self._failure_code = None

    def begin_draining(self) -> None:
        with self._lock:
            if self._state != LifecycleState.FAILED:
                self._state = LifecycleState.DRAINING

    def mark_stopped(self) -> None:
        with self._lock:
            self._state = LifecycleState.STOPPED

    def mark_failed(self, failure_code: str) -> None:
        with self._lock:
            self._state = LifecycleState.FAILED
            self._failure_code = failure_code

    def update_health(self, *, database: str, schema: str) -> None:
        with self._lock:
            self._health = HealthSnapshot(
                database=database,
                schema=schema,
                checked_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            )

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "state": self._state.value,
                "role": self.role,
                "failure_code": self._failure_code,
                "in_flight_requests": self._in_flight,
                "started_at": self._started_at.isoformat().replace("+00:00", "Z"),
                "uptime_seconds": round(max(0.0, time.monotonic() - self._started_monotonic), 3),
                "database": self._health.database,
                "schema": self._health.schema,
                "health_checked_at": self._health.checked_at,
            }

    def try_enter_request(self) -> bool:
        with self._lock:
            if self._state != LifecycleState.READY:
                return False
            self._in_flight += 1
            return True

    def leave_request(self) -> None:
        with self._condition:
            if self._in_flight > 0:
                self._in_flight -= 1
            if self._in_flight == 0:
                self._condition.notify_all()

    @contextmanager
    def request_scope(self) -> Iterator[bool]:
        entered = self.try_enter_request()
        try:
            yield entered
        finally:
            if entered:
                self.leave_request()

    def wait_until_idle(self, timeout_seconds: float) -> bool:
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        with self._condition:
            while self._in_flight > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(timeout=remaining)
            return True
