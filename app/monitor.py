import http.client
import ssl
import time
from dataclasses import dataclass

from app.ssrf import MonitorTarget, request_status, resolve_public_target


@dataclass(frozen=True)
class CheckResult:
    status: str
    status_code: int | None
    latency_ms: float | None
    error_message: str | None


def ensure_public_target(url: str) -> MonitorTarget:
    """Validate and resolve a target, retaining its addresses for the eventual connection."""
    return resolve_public_target(url)


def check_url(url: str, timeout_seconds: float) -> CheckResult:
    try:
        started = time.perf_counter()
        target = ensure_public_target(url)
        status_code = request_status(target, timeout_seconds)
        latency = (time.perf_counter() - started) * 1000
        if 200 <= status_code < 400:
            return CheckResult("up", status_code, round(latency, 2), None)
        return CheckResult("down", status_code, round(latency, 2), f"HTTP {status_code}")
    except (http.client.HTTPException, OSError, ssl.SSLError, ValueError) as exc:
        # Never return arbitrary network exception text, internal IPs, or credentials.
        return CheckResult("down", None, None, type(exc).__name__)
