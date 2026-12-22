import ipaddress
import socket
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx


@dataclass(frozen=True)
class CheckResult:
    status: str
    status_code: int | None
    latency_ms: float | None
    error_message: str | None


def ensure_public_target(url: str) -> None:
    """Reject private, local and non-routable destinations before making a request.

    Redirects are disabled by the checker so an otherwise public URL cannot redirect
    the monitor to a local address. DNS is checked at request time; IP pinning is a
    planned hardening step before supporting untrusted, multi-tenant customers.
    """
    host = urlsplit(url).hostname
    if not host:
        raise ValueError("URL has no hostname")
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError("Hostname could not be resolved") from exc
        addresses = {ipaddress.ip_address(record[4][0]) for record in records}
    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Monitoring private or non-public network addresses is not allowed")


def check_url(url: str, timeout_seconds: float) -> CheckResult:
    try:
        ensure_public_target(url)
        started = time.perf_counter()
        with httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": "OGNIVAR-Monitor/0.1"},
        ) as client:
            # Read response headers only; monitoring must not buffer arbitrary response bodies.
            with client.stream("GET", url) as response:
                status_code = response.status_code
        latency = (time.perf_counter() - started) * 1000
        if 200 <= status_code < 400:
            return CheckResult("up", status_code, round(latency, 2), None)
        return CheckResult("down", status_code, round(latency, 2), f"HTTP {status_code}")
    except (httpx.HTTPError, ValueError, OSError) as exc:
        # Do not expose arbitrary response bodies, credentials or full exception strings.
        return CheckResult("down", None, None, type(exc).__name__)
