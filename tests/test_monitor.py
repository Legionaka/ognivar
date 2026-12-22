import pytest

from app.monitor import ensure_public_target


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8080/health",
        "http://10.0.0.5/",
        "http://192.168.1.10/",
        "http://[::1]/",
    ],
)
def test_monitor_blocks_private_ip_literals(url):
    with pytest.raises(ValueError):
        ensure_public_target(url)


def test_monitor_accepts_public_ip_literal():
    ensure_public_target("https://1.1.1.1/dns-query")


def test_dns_resolution_rejects_private_addresses(monkeypatch):
    import socket

    from app.monitor import ensure_public_target

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.12", 0))
        ],
    )
    with pytest.raises(ValueError, match="non-public"):
        ensure_public_target("https://internal.example.test/health")


def test_http_checker_records_success_and_latency(monkeypatch):
    import httpx

    import app.monitor as monitor

    real_client = httpx.Client

    def client_factory(**kwargs):
        return real_client(
            transport=httpx.MockTransport(lambda _request: httpx.Response(204)), **kwargs
        )

    monkeypatch.setattr(monitor, "ensure_public_target", lambda _url: None)
    monkeypatch.setattr(monitor.httpx, "Client", client_factory)
    result = monitor.check_url("https://example.test/health", 2.0)
    assert result.status == "up"
    assert result.status_code == 204
    assert result.latency_ms is not None
    assert result.error_message is None


def test_http_checker_records_server_error(monkeypatch):
    import httpx

    import app.monitor as monitor

    real_client = httpx.Client

    def client_factory(**kwargs):
        return real_client(
            transport=httpx.MockTransport(lambda _request: httpx.Response(503)), **kwargs
        )

    monkeypatch.setattr(monitor, "ensure_public_target", lambda _url: None)
    monkeypatch.setattr(monitor.httpx, "Client", client_factory)
    result = monitor.check_url("https://example.test/health", 2.0)
    assert result.status == "down"
    assert result.status_code == 503
    assert result.error_message == "HTTP 503"


def test_http_checker_sanitizes_transport_errors(monkeypatch):
    import httpx

    import app.monitor as monitor

    real_client = httpx.Client

    def handler(_request):
        raise httpx.ConnectError("private connection details")

    def client_factory(**kwargs):
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(monitor, "ensure_public_target", lambda _url: None)
    monkeypatch.setattr(monitor.httpx, "Client", client_factory)
    result = monitor.check_url("https://example.test/health", 2.0)
    assert result.status == "down"
    assert result.error_message == "ConnectError"
    assert "private connection details" not in (result.error_message or "")
