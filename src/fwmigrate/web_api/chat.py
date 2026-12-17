"""HTTP endpoints for the floating AI configuration assistant."""

from __future__ import annotations

from hashlib import sha256

from flask import jsonify, make_response, request

from fwmigrate.web_support.request_controls import live_device_access_allowed

_SESSION_COOKIE = "fwmigrate_chat_sid"


def _attach_cookie(response, session_id: str, created: bool) -> None:
    response.headers["Cache-Control"] = "no-store"
    if created:
        response.set_cookie(_SESSION_COOKIE, session_id, httponly=True, samesite="Lax",
                            secure=request.is_secure, path="/")


def _mismatch_message(sess) -> str | None:
    if sess.vendor_mismatch and sess.vendor and sess.vendor_mismatch != sess.vendor:
        return f"Note: Selected vendor indicated {sess.vendor}, while configuration content looks like {sess.vendor_mismatch}."
    return None


def register_chat_routes(app) -> None:
    # Lazy imports preserve the desktop startup path.
    def context():
        from fwmigrate.web_support import chat_credentials, chat_providers, chat_service

        local = live_device_access_allowed(app)
        desktop = local and request.environ.get("fwmigrate.authenticated_desktop") is True
        remember = desktop and chat_credentials.available()
        ctc = chat_providers.ctc_provider(desktop=desktop) if local else None
        sess, created = chat_service.chat_store.get_or_create(request.cookies.get(_SESSION_COOKIE))
        return sess, created, local, remember, ctc

    def hydrate(sess, remember, ctc):
        from fwmigrate.web_support import chat_credentials

        if remember and not sess.hydrated:
            saved = chat_credentials.load()
            for name, identity in (("gemini", "gemini"), ("ctc", ctc.identity if ctc else None)):
                entry = saved.get(name)
                if identity and isinstance(entry, dict) and entry.get("identity") == identity:
                    key = entry.get("key")
                    if isinstance(key, str) and key:
                        setattr(sess, name + "_api_key", key)
                        if name == "ctc":
                            sess.ctc_identity = identity
            if saved.get("selected") == "ctc":
                sess.provider = "ctc"
            sess.hydrated = True

    def status(sess, local, remember, ctc):
        from fwmigrate.web_support import chat_credentials, chat_service

        gemini = chat_service.get_api_key_status(sess.gemini_api_key, allow_env_fallback=local)
        ctc_key = sess.ctc_api_key if ctc and sess.ctc_identity == ctc.identity else None
        ctc_status = {"configured": bool(ctc_key), "source": "session" if ctc_key else None,
                      "masked": "****" if ctc_key else None}
        saved = chat_credentials.load() if remember else {}
        for name, value, identity in (("gemini", gemini, "gemini"), ("ctc", ctc_status, ctc.identity if ctc else None)):
            entry = saved.get(name)
            value["remembered"] = bool(identity and isinstance(entry, dict) and entry.get("identity") == identity
                                       and entry.get("key") == getattr(sess, name + "_api_key"))
        return {"provider": sess.provider, "providers": {"gemini": gemini, "ctc": ctc_status},
                "ctc_available": ctc is not None, "ctc_insecure_http": bool(ctc and ctc.insecure_http),
                "can_remember": remember,
                "key_status": gemini if sess.provider == "gemini" else ctc_status}

    def respond(sess, created, data, code=200):
        response = make_response(jsonify(data), code)
        _attach_cookie(response, sess.session_id, created)
        return response

    def busy(sess, created):
        return respond(sess, created, {"ok": False, "error": "AI chat is busy. Retry when the request finishes."}, 409)

    @app.route("/api/chat", methods=["GET"])
    def chat_state():
        sess, created, local, remember, ctc = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            hydrate(sess, remember, ctc)
            return respond(sess, created, {"history": sess.chat_history, "vendor_mismatch": _mismatch_message(sess),
                                          "context_digest": sess.config_digest,
                                          **status(sess, local, remember, ctc)})
        finally:
            sess.lock.release()

    @app.route("/api/chat/key", methods=["POST"])
    @app.route("/api/chat/settings", methods=["POST", "DELETE"])
    def chat_set_key():
        from fwmigrate.web_support import chat_credentials

        payload = request.get_json(silent=True)
        if payload is None and request.method == "DELETE":
            payload = {}
        if not isinstance(payload, dict):
            return jsonify({"ok": False, "error": "Request body must be a JSON object."}), 400
        sess, created, local, remember, ctc = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            hydrate(sess, remember, ctc)
            provider = payload.get("provider", "gemini" if request.path.endswith("/key") else sess.provider)
            clearing = request.method == "DELETE" or payload.get("api_key") == "" or payload.get("clear") is True
            if provider not in ("gemini", "ctc") or (provider == "ctc" and not ctc and not clearing):
                return respond(sess, created, {"ok": False, "error": "AI provider is unavailable in this deployment."}, 403)
            raw = payload.get("api_key")
            if raw is not None and (not isinstance(raw, str) or len(raw) > 4096 or any(c in raw for c in "\r\n")):
                return respond(sess, created, {"ok": False, "error": "Invalid API credential."}, 400)
            persist = payload.get("remember") is True
            if persist and not remember:
                return respond(sess, created, {"ok": False, "error": "Persistent credentials are desktop-only."}, 403)
            clear = clearing
            attr = provider + "_api_key"
            old = getattr(sess, attr)
            identity = (ctc.identity if ctc else "") if provider == "ctc" else "gemini"
            key = None if clear else (raw.strip() if raw is not None else old)
            if provider == "ctc" and raw is None and sess.ctc_identity != identity:
                key = None
            try:
                if remember and (clear or raw is not None or persist):
                    chat_credentials.save(provider, key if persist and not clear else None, identity)
                elif remember:
                    chat_credentials.select(provider)
            except OSError:
                return respond(sess, created, {"ok": False, "error": "Could not update Windows credential storage."}, 500)
            if sess.provider != provider or raw is not None or old != key:
                sess.chat_history = []
            setattr(sess, attr, key)
            if provider == "ctc":
                sess.ctc_identity = identity
            sess.provider = provider
            return respond(sess, created, {"ok": True, **status(sess, local, remember, ctc)})
        finally:
            sess.lock.release()

    @app.route("/api/chat/test", methods=["POST"])
    def chat_test():
        from fwmigrate.web_support import chat_providers, chat_service

        sess, created, local, remember, ctc = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            hydrate(sess, remember, ctc)
            payload = request.get_json(silent=True) or {}
            if not isinstance(payload, dict):
                return respond(sess, created, {"ok": False, "error": "Invalid request."}, 400)
            provider = payload.get("provider", sess.provider)
            raw = payload.get("api_key")
            if raw is not None and (not isinstance(raw, str) or len(raw) > 4096 or any(c in raw for c in "\r\n")):
                return respond(sess, created, {"ok": False, "error": "Invalid API credential."}, 400)
            if provider not in ("gemini", "ctc") or (provider == "ctc" and not ctc):
                return respond(sess, created, {"ok": False, "error": "Provider unavailable."}, 403)
            try:
                if provider == "ctc":
                    key = raw or (sess.ctc_api_key if sess.ctc_identity == ctc.identity else None)
                    if not key:
                        return respond(sess, created, {"ok": False, "error": "Enter an authorized CTC token."}, 400)
                    chat_providers.call_ctc(provider=ctc, api_key=key,
                                            messages=[{"role": "user", "content": "Reply OK."}], max_tokens=16)
                else:
                    key, _ = chat_service._resolve_api_key(raw or sess.gemini_api_key, allow_env_fallback=local)
                    if not key:
                        raise ValueError("Gemini not configured")
                    if not chat_service._call_gemini(api_key=key, system_prompt="Reply OK.",
                                                     contents=[{"role": "user", "parts": [{"text": "Reply OK."}]}]):
                        raise ValueError("Empty model reply")
                data = {"ok": True, "message": "Connection verified."}
            except Exception as exc:
                data = {"ok": False, "error": chat_providers.provider_error(exc)}
            return respond(sess, created, data)
        finally:
            sess.lock.release()

    @app.route("/api/chat", methods=["POST"])
    def chat_ask():
        from fwmigrate.web_support import chat_service

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"ok": False, "error": "Request body must be a JSON object."}), 400
        question = str(payload.get("question") or "").strip()
        if not question or len(question) > 16000:
            return jsonify({"ok": False, "error": "Question is empty or too long."}), 400
        vendor = str(payload.get("vendor") or "").strip() or "firewall"
        filename = str(payload.get("filename") or "").strip() or "config"
        preview = payload.get("preview") if isinstance(payload.get("preview"), dict) else None
        source_text = payload.get("source_text") if isinstance(payload.get("source_text"), str) else None
        sess, created, local, remember, ctc = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            hydrate(sess, remember, ctc)
            if payload.get("provider", sess.provider) != sess.provider:
                return respond(sess, created, {"ok": False, "error": "AI provider changed. Reopen chat settings before sending.",
                                              **status(sess, local, remember, ctc)}, 409)
            if preview is not None:
                summary = chat_service.build_config_summary(vendor=vendor, filename=filename, preview=preview)
                digest = sha256((vendor + "|" + filename + "|" + str(preview.get("source_digest") if preview else "")
                                 + "|" + (source_text or "") + "|" + summary).encode("utf-8")).hexdigest()
                if sess.config_digest != digest:
                    sess.chat_history = []
                sess.config_summary, sess.config_digest = summary, digest
                sess.vendor, sess.filename = vendor, filename
                detected = chat_service.detect_vendor_from_content(source_text or "")
                sess.vendor_mismatch = detected if detected and detected != vendor else None
            elif source_text or sess.vendor != vendor or sess.filename != filename:
                return respond(sess, created, {"ok": False, "error": "No active firewall configuration context provided."}, 404)
            if not sess.config_summary:
                return respond(sess, created, {"ok": False, "error": "No active firewall configuration context provided."}, 404)
            args = dict(question=question, config_summary=sess.config_summary, vendor=vendor, filename=filename,
                        chat_history=sess.chat_history, vendor_mismatch=sess.vendor_mismatch)
            if sess.provider == "ctc":
                if not ctc or sess.ctc_identity != ctc.identity:
                    return respond(sess, created, {"ok": False, "error": "CTC AI is unavailable or its configuration changed."}, 403)
                ok, reply = chat_service.ask_ctc(provider=ctc, api_key=sess.ctc_api_key, **args)
            else:
                ok, reply = chat_service.ask_gemini(api_key_override=sess.gemini_api_key,
                                                   allow_env_fallback=local, **args)
            if ok:
                # A provider must never echo the active credential into chat history.
                active_key = sess.ctc_api_key if sess.provider == "ctc" else chat_service._resolve_api_key(
                    sess.gemini_api_key, allow_env_fallback=local)[0]
                if active_key:
                    reply = reply.replace(active_key, "[REDACTED]")
                sess.chat_history.extend([{"role": "user", "content": question},
                                          {"role": "assistant", "content": reply}])
                sess.chat_history = sess.chat_history[-20:]
            return respond(sess, created, {"ok": ok, "reply": reply, "history": sess.chat_history,
                                          "vendor_mismatch": _mismatch_message(sess),
                                          **status(sess, local, remember, ctc)})
        finally:
            sess.lock.release()

    @app.route("/api/chat", methods=["DELETE"])
    def chat_clear():
        sess, created, local, remember, ctc = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            sess.chat_history = []
            sess.config_summary = None
            sess.config_digest = None
            return respond(sess, created, {"ok": True})
        finally:
            sess.lock.release()
