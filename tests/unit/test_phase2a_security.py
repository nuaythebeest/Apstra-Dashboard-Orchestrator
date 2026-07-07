import json

from flask import Flask, jsonify, request

from audit import redact_value, summarize_request_payload
from config import env_truthy
from security import register_security_hooks
from services import backup


class ListLogger:
    def __init__(self):
        self.rows = []

    def info(self, message):
        self.rows.append(json.loads(message))


def test_env_truthy_accepts_expected_values(monkeypatch):
    for value in ("1", "true", "TRUE", "yes", "on"):
        monkeypatch.setenv("SAMPLE_BOOL", value)
        assert env_truthy("SAMPLE_BOOL") is True

    monkeypatch.setenv("SAMPLE_BOOL", "false")
    assert env_truthy("SAMPLE_BOOL", default=True) is False

    monkeypatch.delenv("SAMPLE_BOOL", raising=False)
    assert env_truthy("SAMPLE_BOOL", default=True) is True


def test_audit_redacts_sensitive_keys():
    payload = {
        "password": "secret",
        "AuthToken": "token",
        "nested": {"api_key": "key", "safe": "value"},
        "items": ["a", "b"],
    }

    redacted = redact_value("payload", payload)

    assert redacted["password"] == "********"
    assert redacted["AuthToken"] == "********"
    assert redacted["nested"]["api_key"] == "********"
    assert redacted["nested"]["safe"] == "value"
    assert redacted["items"] == {"type": "list", "count": 2}


def test_summarize_request_payload_redacts_json_values():
    app = Flask(__name__)

    with app.test_request_context(
        "/write",
        method="POST",
        json={"password": "secret", "label": "blue", "rows": [1, 2, 3]},
    ):
        summary = summarize_request_payload(request)

    assert summary["type"] == "json"
    assert summary["keys"] == ["label", "password", "rows"]
    assert summary["values"]["password"] == "********"
    assert summary["values"]["label"] == "blue"
    assert summary["values"]["rows"] == {"type": "list", "count": 3}


def test_security_hooks_keep_get_open_and_protect_writes():
    logger = ListLogger()
    app = Flask(__name__)
    register_security_hooks(app, "lab-token", logger)

    @app.get("/read")
    def read_route():
        return jsonify({"ok": True})

    @app.post("/write")
    def write_route():
        data = request.get_json(silent=True) or {}
        if not data.get("label"):
            return jsonify({"error": "label is required"}), 500
        return jsonify({"ok": True})

    client = app.test_client()

    assert client.get("/read").status_code == 200
    assert client.post("/write", json={"label": "blue"}).status_code == 401
    authorized = client.post(
        "/write",
        headers={"X-App-Token": "lab-token"},
        json={"password": "secret"},
    )

    assert authorized.status_code == 500
    assert authorized.get_json()["error"] == "label is required"
    assert logger.rows[-1]["status"] == 500
    assert logger.rows[-1]["payload"]["values"]["password"] == "********"


def test_security_hooks_report_missing_app_token_as_setup_error():
    logger = ListLogger()
    app = Flask(__name__)
    register_security_hooks(app, "", logger)

    @app.post("/write")
    def write_route():
        return jsonify({"ok": True})

    response = app.test_client().post("/write", json={})

    assert response.status_code == 503
    assert response.get_json()["error"] == "APP_TOKEN is required for write operations"
    assert logger.rows[-1]["status"] == 503


def test_backup_schedules_strip_password_on_load_and_save(tmp_path):
    schedule_file = tmp_path / "schedules.json"
    backup.write_json_file(
        schedule_file,
        {
            "schedules": [
                {"id": "one", "host": "10.1.1.1", "username": "admin", "password": "secret"}
            ]
        },
    )

    loaded = backup.read_backup_schedules(schedule_file)
    stored = backup.load_json_file(schedule_file, {})

    assert loaded == [{"id": "one", "host": "10.1.1.1", "username": "admin"}]
    assert "password" not in stored["schedules"][0]

    backup.write_backup_schedules(
        schedule_file,
        [{"id": "two", "host": "10.1.1.2", "username": "admin", "password": "secret"}],
    )
    stored = backup.load_json_file(schedule_file, {})

    assert stored["schedules"] == [{"id": "two", "host": "10.1.1.2", "username": "admin"}]
