import socket

import pytest

import app.monitor as monitor
import app.ssrf as ssrf


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/health",
        "http://10.0.0.5/",
        "http://192.168.1.10/",
        "http://[::1]/",
        "http://localhost/",
        "http://metadata.google.internal/",
        "http://service.local/",
        "https://example.com:8443/health",
        "http://example.com:0/health",
    ],
)
def test_monitor_blocks_local_or_non_public_targets(url):
    with pytest.raises(ValueError):
        monitor.ensure_public_target(url)


def test_monitor_accepts_public_ip_literal():
    target = monitor.ensure_public_target("https://1.1.1.1/dns-query")
    assert target.host == "1.1.1.1"
    assert target.port == 443
    assert target.addresses


def test_dns_resolution_rejects_private_addresses(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.12", 443))
        ],
    )
    with pytest.raises(ValueError, match="non-public"):
        monitor.ensure_public_target("https://example.net/health")


def test_dns_resolution_rejects_mixed_public_and_private_addresses(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.9", 443)),
        ],
    )
    with pytest.raises(ValueError, match="non-public"):
        monitor.ensure_public_target("https://example.net/health")


def test_dns_resolution_rejects_empty_answer(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: [])
    with pytest.raises(ValueError, match="did not resolve"):
        monitor.ensure_public_target("https://example.net/health")


def test_parse_monitor_url_encodes_unicode_path_and_query():
    target = ssrf.parse_monitor_url("https://example.net/health/über?q=café")
    assert target.request_target == "/health/%C3%BCber?q=caf%C3%A9"


def test_http_connection_uses_the_pinned_address(monkeypatch):
    target = ssrf.MonitorTarget(
        scheme="http",
        host="example.net",
        port=80,
        request_target="/health",
        host_header="example.net",
        addresses=((socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 80)),),
    )

    class FakeSocket:
        def __init__(self):
            self.connected_to = None

        def settimeout(self, _timeout):
            pass

        def connect(self, address):
            self.connected_to = address

        def close(self):
            pass

    fake_socket = FakeSocket()
    monkeypatch.setattr(ssrf.socket, "socket", lambda *_args: fake_socket)
    connection = ssrf.PinnedHTTPConnection(
        target.host, target.port, target.addresses, timeout=2.0
    )
    connection.connect()
    assert fake_socket.connected_to == ("1.1.1.1", 80)
    connection.close()


def test_https_pinning_preserves_hostname_for_tls(monkeypatch):
    target = ssrf.MonitorTarget(
        scheme="https",
        host="example.net",
        port=443,
        request_target="/health",
        host_header="example.net",
        addresses=((socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),),
    )

    class FakeSocket:
        def settimeout(self, _timeout):
            pass

        def connect(self, _address):
            pass

        def close(self):
            pass

    class FakeContext:
        server_hostname = None

        def wrap_socket(self, raw_socket, server_hostname):
            self.server_hostname = server_hostname
            return raw_socket

    context = FakeContext()
    monkeypatch.setattr(ssrf.socket, "socket", lambda *_args: FakeSocket())
    monkeypatch.setattr(ssrf.ssl, "create_default_context", lambda: context)
    connection = ssrf.PinnedHTTPSConnection(
        target.host, target.port, target.addresses, timeout=2.0
    )
    connection.connect()
    assert context.server_hostname == "example.net"
    connection.close()


def test_http_request_sets_exactly_one_original_host_header(monkeypatch):
    calls = {"request": None, "headers": [], "ended": False}

    class FakeResponse:
        status = 204

    class FakeConnection:
        def __init__(self, *_args):
            pass

        def putrequest(self, method, path, *, skip_host=False):
            calls["request"] = (method, path, skip_host)

        def putheader(self, name, value):
            calls["headers"].append((name, value))

        def endheaders(self):
            calls["ended"] = True

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    target = ssrf.MonitorTarget(
        scheme="http",
        host="example.net",
        port=80,
        request_target="/health",
        host_header="example.net",
        addresses=((socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 80)),),
    )
    monkeypatch.setattr(ssrf, "PinnedHTTPConnection", FakeConnection)
    assert ssrf.request_status(target, timeout_seconds=2.0) == 204
    assert calls["request"] == ("GET", "/health", True)
    assert [value for name, value in calls["headers"] if name.lower() == "host"] == [
        "example.net"
    ]
    assert calls["ended"] is True


def test_http_checker_records_success_and_latency(monkeypatch):
    target = ssrf.MonitorTarget(
        scheme="https",
        host="example.net",
        port=443,
        request_target="/health",
        host_header="example.net",
        addresses=((socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),),
    )
    monkeypatch.setattr(monitor, "ensure_public_target", lambda _url: target)
    monkeypatch.setattr(monitor, "request_status", lambda *_args: 204)
    result = monitor.check_url("https://example.net/health", 2.0)
    assert result.status == "up"
    assert result.status_code == 204
    assert result.latency_ms is not None
    assert result.error_message is None


def test_http_checker_records_server_error(monkeypatch):
    target = ssrf.MonitorTarget(
        scheme="https",
        host="example.net",
        port=443,
        request_target="/health",
        host_header="example.net",
        addresses=((socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),),
    )
    monkeypatch.setattr(monitor, "ensure_public_target", lambda _url: target)
    monkeypatch.setattr(monitor, "request_status", lambda *_args: 503)
    result = monitor.check_url("https://example.net/health", 2.0)
    assert result.status == "down"
    assert result.status_code == 503
    assert result.error_message == "HTTP 503"


def test_http_checker_sanitizes_transport_errors(monkeypatch):
    target = ssrf.MonitorTarget(
        scheme="https",
        host="example.net",
        port=443,
        request_target="/health",
        host_header="example.net",
        addresses=((socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),),
    )

    def fail_request(*_args):
        raise OSError("internal connection metadata")

    monkeypatch.setattr(monitor, "ensure_public_target", lambda _url: target)
    monkeypatch.setattr(monitor, "request_status", fail_request)
    result = monitor.check_url("https://example.net/health", 2.0)
    assert result.status == "down"
    assert result.error_message == "OSError"
    assert "internal connection metadata" not in (result.error_message or "")
