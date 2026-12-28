import json
import logging

from app.observability import JsonLogFormatter, normalize_request_id


def test_request_id_accepts_uuid_and_rejects_untrusted_arbitrary_text():
    supplied = "7a5b2a0e-7f8b-4d25-8d92-3b98b3f37f01"

    assert normalize_request_id(supplied) == supplied
    assert normalize_request_id("not-a-uuid\nforged-log-line") != "not-a-uuid\nforged-log-line"


def test_json_log_formatter_emits_stable_safe_fields():
    record = logging.LogRecord(
        "ognivar.api",
        logging.INFO,
        "api.py",
        42,
        "request_completed",
        (),
        None,
    )
    record.event = "http.request.completed"
    record.request_id = "7a5b2a0e-7f8b-4d25-8d92-3b98b3f37f01"
    record.method = "GET"
    record.path = "/health"
    record.status_code = 200
    record.duration_ms = 2.5
    record.authorization = "must-not-be-serialized"

    payload = json.loads(JsonLogFormatter().format(record))

    assert payload["level"] == "info"
    assert payload["event"] == "http.request.completed"
    assert payload["request_id"] == record.request_id
    assert payload["method"] == "GET"
    assert payload["status_code"] == 200
    assert "authorization" not in payload


def test_http_response_includes_request_id_and_logs_request(client, caplog):
    supplied = "7a5b2a0e-7f8b-4d25-8d92-3b98b3f37f01"
    api_logger = logging.getLogger("ognivar.api")
    api_logger.addHandler(caplog.handler)
    try:
        with caplog.at_level(logging.INFO, logger="ognivar.api"):
            response = client.get("/health", headers={"X-Request-ID": supplied})
    finally:
        api_logger.removeHandler(caplog.handler)

    assert response.status_code == 200
    assert response.headers["X-Request-ID"] == supplied
    assert any(
        getattr(record, "event", None) == "http.request.completed"
        and getattr(record, "request_id", None) == supplied
        for record in caplog.records
    )
