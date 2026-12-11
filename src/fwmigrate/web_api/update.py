"""HTTP endpoints for desktop/local update checking and automatic installation."""

from __future__ import annotations

import logging

from flask import jsonify

from fwmigrate.application.update import UpdateApplicationService, safe_update_error
from fwmigrate.web_support.request_controls import live_device_access_allowed

_LOGGER = logging.getLogger(__name__)
def register_update_routes(app) -> None:
    @app.route("/api/update/check", methods=["GET"])
    def check_update():
        is_loopback = live_device_access_allowed(app)
        return jsonify(UpdateApplicationService().check(is_local=is_loopback))

    @app.route("/api/update/install", methods=["POST"])
    def install_update():
        if not live_device_access_allowed(app):
            return jsonify({
                "success": False,
                "error": "Self-update is only allowed from local loopback desktop or source sessions.",
            }), 403
        try:
            return jsonify(UpdateApplicationService().install(is_local=True))
        except (ValueError, RuntimeError) as exc:
            return jsonify({"success": False, "error": safe_update_error(exc)}), 400
        except Exception:
            _LOGGER.exception("Update installation failed")
            return jsonify({"success": False, "error": "Update installation failed."}), 500
