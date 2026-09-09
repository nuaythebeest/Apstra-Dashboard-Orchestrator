import json
import logging
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler


REDACT_KEYS = ("password", "token", "secret", "auth", "key", "community")


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def setup_audit_logger(audit_log_file):
    logger = logging.getLogger("apstra_lab_audit")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        audit_log_file.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(audit_log_file, maxBytes=5 * 1024 * 1024, backupCount=3)
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    return logger


def redact_value(key, value):
    if any(marker in str(key).lower() for marker in REDACT_KEYS):
        return "********"
    if isinstance(value, dict):
        return {k: redact_value(k, v) for k, v in value.items()}
    if isinstance(value, list):
        return {"type": "list", "count": len(value)}
    if isinstance(value, str):
        return value if len(value) <= 120 else f"{value[:120]}...({len(value)} chars)"
    return value


def summarize_request_payload(request):
    if request.is_json:
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            return {
                "type": "json",
                "keys": sorted(data.keys()),
                "values": {k: redact_value(k, v) for k, v in data.items()},
            }
        if isinstance(data, list):
            return {"type": "json-list", "count": len(data)}
    if request.form:
        return {"type": "form", "keys": sorted(request.form.keys())}
    if request.content_length:
        return {"type": "body", "content_length": request.content_length}
    return {"type": "empty"}


def audit_write_request(logger, request, response, started):
    event = {
        "ts": utc_now_iso(),
        "method": request.method,
        "path": request.path,
        "endpoint": request.endpoint,
        "remote_addr": request.headers.get("X-Forwarded-For", request.remote_addr),
        "status": response.status_code,
        "duration_ms": int((time.time() - started) * 1000),
        "payload": summarize_request_payload(request),
    }
    logger.info(json.dumps(event, sort_keys=True))
