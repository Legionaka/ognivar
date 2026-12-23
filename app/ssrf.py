"""Public-only outbound HTTP targets with DNS-pinned socket connections."""

import http.client
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

AddressInfo = tuple[int, int, int, str, tuple]


@dataclass(frozen=True)
class MonitorTarget:
    scheme: str
    host: str
    port: int
    request_target: str
    host_header: str
    addresses: tuple[AddressInfo, ...] = ()


def parse_monitor_url(value: str) -> MonitorTarget:
    """Parse a public HTTP(S) monitor URL without performing network I/O."""
    candidate = value.strip()
    if not candidate or any(ord(character) < 32 for character in candidate) or "\\" in candidate:
        raise ValueError("Invalid monitor URL")
    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must be an absolute HTTP or HTTPS address")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing credentials are not allowed")

    expected_port = 80 if scheme == "http" else 443
    try:
        parsed_port = parsed.port
        port = parsed_port if parsed_port is not None else expected_port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port") from exc
    if port != expected_port:
        raise ValueError("Monitor targets may use only HTTP port 80 or HTTPS port 443")

    raw_host = parsed.hostname.lower().rstrip(".")
    if not raw_host or "%" in raw_host:
        raise ValueError("Invalid monitor hostname")

    try:
        address = ipaddress.ip_address(raw_host)
    except ValueError:
        try:
            host = raw_host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Invalid internationalized hostname") from exc
        if "." not in host or len(host) > 253:
            raise ValueError("Monitor hostname must be a fully qualified public DNS name") from None
        reserved_suffixes = (
            ".localhost",
            ".local",
            ".internal",
            ".test",
            ".example",
            ".invalid",
            ".onion",
            ".home",
            ".lan",
        )
        if host in {"localhost", "localhost.localdomain"} or host.endswith(reserved_suffixes):
            raise ValueError("Local or reserved hostnames are not allowed") from None
        labels = host.split(".")
        if any(
            not label
            or len(label) > 63
            or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
            for label in labels
        ):
            raise ValueError("Invalid DNS hostname") from None
    else:
        if not address.is_global:
            raise ValueError("Private or non-routable IP targets are not allowed")
        host = str(address)

    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parsed.query, safe="/?@!$&'()*+,;=:%-._~")
    request_target = f"{path}?{query}" if query else path
    host_header = f"[{host}]" if ":" in host else host
    return MonitorTarget(
        scheme=scheme,
        host=host,
        port=port,
        request_target=request_target,
        host_header=host_header,
    )


def parse_webhook_url(value: str) -> MonitorTarget:
    """Validate an HTTPS-only webhook URL without performing network I/O."""
    target = parse_monitor_url(value)
    if target.scheme != "https":
        raise ValueError("Webhook destinations must use HTTPS")
    return target


def _is_public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global


def resolve_public_target(value: str) -> MonitorTarget:
    """Resolve a target once and reject the entire answer if any address is non-public."""
    target = parse_monitor_url(value)
    try:
        records = socket.getaddrinfo(
            target.host,
            target.port,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
    except OSError as exc:
        raise ValueError("Hostname could not be resolved") from exc

    addresses: list[AddressInfo] = []
    seen: set[tuple[int, tuple]] = set()
    for family, socktype, protocol, canonical_name, sockaddr in records:
        if not _is_public_address(sockaddr[0]):
            raise ValueError("Monitoring private or non-public network addresses is not allowed")
        if family == socket.AF_INET6 and len(sockaddr) > 3 and sockaddr[3] != 0:
            raise ValueError("Scoped IPv6 destinations are not allowed")
        identity = (family, sockaddr)
        if identity not in seen:
            addresses.append((family, socktype, protocol, canonical_name, sockaddr))
            seen.add(identity)
    if not addresses:
        raise ValueError("Hostname did not resolve to a usable address")
    return MonitorTarget(
        scheme=target.scheme,
        host=target.host,
        port=target.port,
        request_target=target.request_target,
        host_header=target.host_header,
        addresses=tuple(addresses),
    )


def _connect_to_pinned_address(addresses: tuple[AddressInfo, ...], timeout: float) -> socket.socket:
    last_error: OSError | None = None
    for family, socktype, protocol, _canonical_name, sockaddr in addresses:
        connection = socket.socket(family, socktype, protocol)
        connection.settimeout(timeout)
        try:
            connection.connect(sockaddr)
            return connection
        except OSError as exc:
            last_error = exc
            connection.close()
    if last_error is not None:
        raise last_error
    raise OSError("No public address available for connection")


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection that dials only the addresses captured during validation."""

    def __init__(self, host: str, port: int, addresses: tuple[AddressInfo, ...], timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_addresses = addresses

    def connect(self) -> None:
        self.sock = _connect_to_pinned_address(self._pinned_addresses, self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to resolved IPs while retaining hostname TLS verification."""

    def __init__(self, host: str, port: int, addresses: tuple[AddressInfo, ...], timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_addresses = addresses

    def connect(self) -> None:
        last_error: OSError | None = None
        for family, socktype, protocol, _canonical_name, sockaddr in self._pinned_addresses:
            raw_socket = socket.socket(family, socktype, protocol)
            raw_socket.settimeout(self.timeout)
            try:
                raw_socket.connect(sockaddr)
                self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
                return
            except (OSError, ssl.SSLError) as exc:
                last_error = exc
                raw_socket.close()
        if last_error is not None:
            raise last_error
        raise OSError("No public address available for TLS connection")


def request_status(target: MonitorTarget, timeout_seconds: float) -> int:
    """Perform one GET without redirects, proxies, DNS re-resolution, or body buffering."""
    connection_type = PinnedHTTPSConnection if target.scheme == "https" else PinnedHTTPConnection
    connection = connection_type(
        target.host,
        target.port,
        target.addresses,
        timeout_seconds,
    )
    try:
        connection.putrequest("GET", target.request_target, skip_host=True)
        connection.putheader("Host", target.host_header)
        connection.putheader("User-Agent", "OGNIVAR-Monitor/0.2")
        connection.putheader("Accept", "*/*")
        connection.putheader("Connection", "close")
        connection.endheaders()
        response = connection.getresponse()
        return response.status
    finally:
        connection.close()
