"""HTTP endpoints for coordinating safe desktop update shutdown."""

from __future__ import annotations

from flask import jsonify

from fwmigrate.web_support.request_controls import live_device_access_allowed

def register_update_routes(app) -> None:
    @app.route("/api/update/prepare-shutdown", methods=["POST"])
    def prepare_update_shutdown():
        if not live_device_access_allowed(app):
            return jsonify({"success": False, "error": "Update shutdown is only allowed from local loopback sessions."}), 403
        gate = app.extensions["request_controls"]["shutdown_gate"]
        if not gate.begin_shutdown(timeout=120.0):
            return jsonify({
                "success": False,
                "error": "Active application tasks did not finish before the update timeout.",
                "error_code": "active_tasks_timeout",
            }), 409
        return jsonify({"success": True, "drained": True})

    @app.route("/api/update/cancel-shutdown", methods=["POST"])
    def cancel_update_shutdown():
        if not live_device_access_allowed(app):
            return jsonify({"success": False, "error": "Update shutdown is only allowed from local loopback sessions."}), 403
        app.extensions["request_controls"]["shutdown_gate"].resume()
        return jsonify({"success": True})
