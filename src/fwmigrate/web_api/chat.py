"""HTTP endpoints for the floating AI configuration assistant (/api/chat)."""

from __future__ import annotations

from flask import jsonify, make_response, request

from fwmigrate.application.chat import ChatApplicationError, ChatApplicationService
from fwmigrate.web_support.request_controls import live_device_access_allowed

_SESSION_COOKIE = "fwmigrate_chat_sid"


def _attach_cookie(response, session_id: str, created: bool) -> None:
    if created:
        response.set_cookie(
            _SESSION_COOKIE,
            session_id,
            httponly=True,
            samesite="Lax",
            secure=request.is_secure,
            path="/",
        )


def register_chat_routes(app) -> None:
    service = app.config.get("CHAT_APPLICATION_SERVICE") or ChatApplicationService()
    app.extensions["chat_application_service"] = service

    @app.route("/api/chat", methods=["GET"])
    def chat_state():
        return jsonify(service.state(
            request.cookies.get(_SESSION_COOKIE),
            allow_env_fallback=live_device_access_allowed(app),
        ))

    @app.route("/api/chat/key", methods=["POST"])
    def chat_set_key():
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "Request body must be a JSON object."}), 400
        allow_env = live_device_access_allowed(app)
        result = service.set_key(request.cookies.get(_SESSION_COOKIE), payload.get("api_key"), allow_env_fallback=allow_env)
        response = make_response(jsonify({"ok": result["ok"], "key_status": result["key_status"]}))
        _attach_cookie(response, result["session_id"], result["created"])
        return response

    @app.route("/api/chat", methods=["POST"])
    def chat_ask():
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "Request body must be a JSON object."}), 400
        try:
            result = service.ask(
                request.cookies.get(_SESSION_COOKIE), payload,
                allow_env_fallback=live_device_access_allowed(app),
            )
        except ChatApplicationError as exc:
            return jsonify({"success": False, "error": str(exc)}), exc.status
        response = make_response(jsonify({key: value for key, value in result.items() if key not in {"session_id", "created"}}))
        _attach_cookie(response, result["session_id"], result["created"])
        return response

    @app.route("/api/chat", methods=["DELETE"])
    def chat_clear():
        return jsonify(service.clear(request.cookies.get(_SESSION_COOKIE)))
