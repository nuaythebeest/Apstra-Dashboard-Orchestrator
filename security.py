import secrets
import time

from flask import g, jsonify, request

from audit import audit_write_request


def is_mutating_request():
    return request.method in {"POST", "PUT", "PATCH", "DELETE"}


def register_security_hooks(app, app_token, audit_logger):
    @app.before_request
    def require_token_for_write_routes():
        g.audit_start = time.time()
        if not is_mutating_request():
            return None
        if not app_token:
            return jsonify({"error": "APP_TOKEN is required for write operations"}), 503
        supplied = request.headers.get("X-App-Token", "")
        if not secrets.compare_digest(supplied, app_token):
            return jsonify({"error": "Valid X-App-Token is required"}), 401
        return None

    @app.after_request
    def audit_write_routes(response):
        if is_mutating_request():
            started = getattr(g, "audit_start", time.time())
            audit_write_request(audit_logger, request, response, started)
        return response
