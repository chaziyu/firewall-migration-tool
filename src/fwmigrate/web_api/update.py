"""HTTP endpoints for desktop update coordination and legacy desktop compatibility."""

from __future__ import annotations

import logging

from flask import jsonify

from fwmigrate.web_support.request_controls import live_device_access_allowed

_LOGGER = logging.getLogger(__name__)
_SAFE_UPDATE_PREFIXES = (
    "Already on the latest version",
    "Unable to reach the update service",
    "Update service returned HTTP",
    "No Windows executable asset found",
    "Downloaded executable is invalid or corrupted",
    "Release is missing required SHA256SUMS.txt",
    "SHA-256 checksum verification failed",
    "Update executable failed Authenticode signature check",
    "Refusing to download update from untrusted host",
    "An update is already being staged",
    "A previous update attempt could not be recovered safely",
)


def _safe_update_error(exc: Exception) -> str:
    msg = str(exc).strip()
    if any(msg.startswith(prefix) for prefix in _SAFE_UPDATE_PREFIXES):
        return msg
    return "Update installation failed."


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

    @app.route("/api/update/check", methods=["GET"])
    def check_update():
        from fwmigrate.web_support.update_service import check_for_updates, is_frozen_desktop_exe

        if not live_device_access_allowed(app) or not is_frozen_desktop_exe():
            return jsonify({"success": False, "error": "Self-update is only supported by the desktop executable."}), 403
        return jsonify(check_for_updates(is_loopback=True))

    @app.route("/api/update/install", methods=["POST"])
    def install_update():
        from fwmigrate.web_support.update_service import is_frozen_desktop_exe

        if not live_device_access_allowed(app) or not is_frozen_desktop_exe():
            return jsonify({
                "success": False,
                "error": "Self-update is only supported by the desktop executable.",
            }), 403
        try:
            from fwmigrate.web_support.update_service import download_and_trigger_install

            return jsonify(download_and_trigger_install())
        except (ValueError, RuntimeError) as exc:
            return jsonify({"success": False, "error": _safe_update_error(exc)}), 400
        except Exception:
            _LOGGER.exception("Update installation failed")
            return jsonify({"success": False, "error": "Update installation failed."}), 500
