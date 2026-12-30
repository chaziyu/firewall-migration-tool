"""HTTP endpoints for the unified Google AI (Gemini) configuration assistant."""

from __future__ import annotations

from hashlib import sha256
import json
import secrets
from time import perf_counter

from flask import jsonify, make_response, request

from fwmigrate.web_support.request_controls import live_device_access_allowed

_SESSION_COOKIE = "fwmigrate_chat_sid"


def _attach_cookie(response, session_id: str, created: bool) -> None:
    response.headers["Cache-Control"] = "no-store"
    if created:
        response.set_cookie(
            _SESSION_COOKIE,
            session_id,
            httponly=True,
            samesite="Lax",
            secure=request.is_secure,
            path="/",
        )


def _mismatch_message(sess) -> str | None:
    if sess.vendor_mismatch and sess.vendor and sess.vendor_mismatch != sess.vendor:
        return f"Note: Selected vendor indicated {sess.vendor}, while configuration content looks like {sess.vendor_mismatch}."
    return None


def register_chat_routes(app) -> None:
    def trusted_local() -> bool:
        if not live_device_access_allowed(app):
            return False
        if request.environ.get("fwmigrate.authenticated_desktop") is True:
            return True
        expected = app.config.get("LOCAL_AI_TOKEN")
        supplied = request.headers.get("X-FWMigrate-Local-AI", "")
        return bool(expected and supplied.isascii() and secrets.compare_digest(supplied, expected))

    @app.before_request
    def protect_local_chat():
        if not (request.path == "/api/chat" or request.path.startswith("/api/chat/")):
            return None
        if live_device_access_allowed(app):
            if app.config.get("LOCAL_AI_TOKEN") and not trusted_local():
                return jsonify({"ok": False, "error": "Open the browser launched by Local Mode Web.bat to access AI settings."}), 403
        return None

    def saved_stamp(saved: dict) -> str:
        return sha256(
            json.dumps([saved.get("google_ai"), saved.get("google_revision")], sort_keys=True).encode("utf-8")
        ).hexdigest()

    def context():
        from fwmigrate.web_support import chat_credentials, chat_service

        trusted = trusted_local()
        remember = trusted and chat_credentials.available()
        store = chat_service.chat_store
        sess, created = store.get_or_create(request.cookies.get(_SESSION_COOKIE))
        if not created and sess.trusted_credentials != trusted:
            sess, created = store.get_or_create(None)
        sess.trusted_credentials = trusted
        return sess, created, remember

    def clear_context(sess) -> None:
        sess.reset_requested.clear()
        sess.chat_history = []
        sess.working_context.clear()
        sess.config_summary = None
        sess.config_digest = None
        sess.context_cache.clear()
        sess.vendor = None
        sess.filename = None
        sess.vendor_mismatch = None

    def source_identity(vendor: str, digest: str, evidence_id: str, filename: str) -> str:
        return sha256(json.dumps([vendor, digest, evidence_id, filename]).encode()).hexdigest()

    def hydrate(sess, remember: bool) -> None:
        from fwmigrate.web_support import chat_credentials, chat_providers

        if sess.reset_requested.is_set():
            clear_context(sess)
        if not remember:
            if not sess.google_model:
                sess.google_model = chat_providers.DEFAULT_MODEL
            if not sess.google_models:
                sess.google_models = list(chat_providers.FALLBACK_MODELS)
            return
        saved = chat_credentials.load()
        stamp = saved_stamp(saved)
        first = not sess.hydrated
        sess.hydrated = True
        if first or stamp != sess.google_saved_stamp:
            entry = saved.get("google_ai")
            had_key = bool(sess.google_api_key)
            sess.google_api_key = None
            sess.google_model = chat_providers.DEFAULT_MODEL
            if not sess.google_models:
                sess.google_models = list(chat_providers.FALLBACK_MODELS)
            if isinstance(entry, dict):
                try:
                    api_key = chat_providers.validate_api_key(entry.get("api_key"))
                    model = chat_providers.validate_model(entry.get("model") or chat_providers.DEFAULT_MODEL)
                    sess.google_api_key = api_key
                    sess.google_model = model
                except ValueError:
                    pass
            if not first and (had_key != bool(sess.google_api_key)):
                sess.chat_history = []
                sess.working_context.clear()
                sess.context_cache.clear()
            sess.google_saved_stamp = stamp

    def status(sess, remember: bool) -> dict:
        from fwmigrate.web_support import chat_providers

        models = sess.google_models or list(chat_providers.FALLBACK_MODELS)
        return {
            "provider": "google_ai",
            "configured": bool(sess.google_api_key),
            "model": sess.google_model or chat_providers.DEFAULT_MODEL,
            "models": models,
            "can_remember": remember,
        }

    def respond(sess, created: bool, data: dict, code: int = 200):
        response = make_response(jsonify(data), code)
        _attach_cookie(response, sess.session_id, created)
        return response

    def busy(sess, created: bool):
        return respond(sess, created, {"ok": False, "error": "AI chat is busy. Retry when the request finishes."}, 409)

    @app.route("/api/chat", methods=["GET"])
    def chat_state():
        sess, created, remember = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            hydrate(sess, remember)
            matches = True
            if request.args.get("scope") == "source":
                matches = bool(
                    request.args.get("source_digest")
                    and sess.config_digest == source_identity(
                        request.args.get("vendor", ""),
                        request.args.get("source_digest", ""),
                        request.args.get("evidence_id", ""),
                        request.args.get("filename", ""),
                    )
                )
            elif request.args.get("scope") == "workspace":
                matches = sess.config_digest == f"workspace:{request.args.get('workspace_mode', '')}"
            return respond(
                sess,
                created,
                {
                    **status(sess, remember),
                    "history": sess.chat_history if matches else [],
                    "vendor_mismatch": _mismatch_message(sess) if matches else None,
                },
            )
        finally:
            sess.lock.release()

    @app.route("/api/chat/credentials", methods=["POST"])
    def chat_save_key():
        from fwmigrate.web_support import chat_credentials, chat_providers

        sess, created, remember = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            hydrate(sess, remember)
            payload = request.get_json(silent=True)
            if not isinstance(payload, dict):
                return respond(sess, created, {"ok": False, "error": "Invalid JSON body."}, 400)
            try:
                api_key = chat_providers.validate_api_key(payload.get("api_key"))
            except ValueError as exc:
                return respond(sess, created, {"ok": False, "error": str(exc)}, 400)

            try:
                models = chat_providers.fetch_models(api_key=api_key)
            except Exception as exc:
                return respond(sess, created, {"ok": False, "error": chat_providers.provider_error(exc)}, 400)

            preferred = payload.get("model") or sess.google_model
            model = chat_providers.pick_default_model(models, preferred if isinstance(preferred, str) else None)

            if remember:
                chat_credentials.save_google_ai(api_key=api_key, model=model)
                sess.google_saved_stamp = saved_stamp(chat_credentials.load())
            sess.google_api_key = api_key
            sess.google_model = model
            sess.google_models = models
            sess.chat_history = []
            sess.working_context.clear()
            sess.context_cache.clear()
            sess.config_summary = None
            sess.config_digest = None
            return respond(sess, created, {"ok": True, "message": "API key verified and models loaded.", **status(sess, remember)})
        finally:
            sess.lock.release()

    @app.route("/api/chat/credentials", methods=["DELETE"])
    def chat_remove_key():
        from fwmigrate.web_support import chat_credentials, chat_providers

        sess, created, remember = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            hydrate(sess, remember)
            if remember:
                chat_credentials.remove_google_ai()
                sess.google_saved_stamp = saved_stamp(chat_credentials.load())
            sess.google_api_key = None
            sess.google_models = list(chat_providers.FALLBACK_MODELS)
            clear_context(sess)
            return respond(sess, created, {"ok": True, **status(sess, remember)})
        finally:
            sess.lock.release()

    @app.route("/api/chat/model", methods=["POST"])
    def chat_set_model():
        from fwmigrate.web_support import chat_credentials, chat_providers

        sess, created, remember = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            hydrate(sess, remember)
            payload = request.get_json(silent=True) or {}
            if not isinstance(payload, dict):
                return respond(sess, created, {"ok": False, "error": "Invalid request."}, 400)
            try:
                model = chat_providers.validate_model(payload.get("model"))
            except ValueError as exc:
                return respond(sess, created, {"ok": False, "error": str(exc)}, 400)
            sess.google_model = model
            if remember and sess.google_api_key:
                chat_credentials.save_model(model)
                sess.google_saved_stamp = saved_stamp(chat_credentials.load())
            return respond(sess, created, {"ok": True, **status(sess, remember)})
        finally:
            sess.lock.release()

    @app.route("/api/chat", methods=["POST"])
    def chat_ask():
        from fwmigrate.web_support import chat_providers, chat_service
        from fwmigrate.web_support.chat_context import context_route, report_context_budget, report_history, retain_user_context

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
        sess, created, remember = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            hydrate(sess, remember)
            if not sess.google_api_key:
                return respond(sess, created, {"ok": False, "error": "Enter your Google AI API key in AI Settings."}, 400)

            model = sess.google_model or chat_providers.DEFAULT_MODEL
            if payload.get("model"):
                try:
                    model = chat_providers.validate_model(payload["model"])
                except ValueError as exc:
                    return respond(sess, created, {"ok": False, "error": str(exc)}, 400)

            started = perf_counter()
            mode = str(payload.get("workspace_mode") or "report")
            context_hit = False
            if mode != "report":
                from fwmigrate.web_support.workspace_chat import MODE_GUIDANCE, workspace_summary

                if mode not in MODE_GUIDANCE:
                    return respond(sess, created, {"ok": False, "error": "Unsupported workspace mode."}, 400)
                digest = f"workspace:{mode}"
                if sess.config_digest != digest:
                    sess.chat_history = []
                    sess.working_context.clear()
                    sess.context_cache.clear()
                sess.config_digest = digest
                sess.config_summary = workspace_summary(mode, payload.get("workspace_snapshot") or {})
                sess.vendor = vendor
                sess.filename = filename
                sess.vendor_mismatch = None
                route = "workspace"
            elif payload.get("source_digest"):
                from fwmigrate.web_support.source_session import resolve_source_session

                entry, error = resolve_source_session(
                    app,
                    vendor=vendor,
                    source_digest=str(payload.get("source_digest")),
                    evidence_id=payload.get("evidence_id"),
                )
                if error is not None or entry is None:
                    return respond(sess, created, {"ok": False, "error": "Source session unavailable. Re-upload the configuration."}, 410)
                identity = source_identity(vendor, entry.digest, entry.evidence_id, filename)
                route = context_route(question, bool(sess.working_context or report_history(sess.chat_history)))
                if sess.config_digest != identity:
                    sess.chat_history = []
                    sess.working_context.clear()
                    sess.context_cache.clear()
                sess.config_digest = identity
                budget = report_context_budget(question, route, 20000, bool(sess.working_context or report_history(sess.chat_history)))
                focus = chat_service.retrieval_question(question, report_history(sess.chat_history), sess.working_context)
                cache_key = f"{identity}:{route}:{budget}:{sha256(focus.encode()).hexdigest()[:16]}"
                summary = sess.context_cache.get(cache_key)
                if route == "general":
                    summary = ""
                elif summary is not None:
                    context_hit = True
                    sess.context_cache.move_to_end(cache_key)
                else:
                    summary = chat_service.build_config_summary(
                        vendor=vendor,
                        filename=filename,
                        preview=entry.preview or preview or {},
                        question=focus,
                        max_chars=budget,
                    )
                    sess.context_cache[cache_key] = summary
                    while len(sess.context_cache) > 4:
                        sess.context_cache.popitem(last=False)
                sess.config_summary = summary
                sess.vendor = vendor
                sess.filename = filename
                sess.vendor_mismatch = None
            else:
                route = context_route(question, bool(sess.working_context or report_history(sess.chat_history)))
                digest = sha256(json.dumps([vendor, filename, bool(preview)]).encode()).hexdigest()
                if sess.config_digest != digest:
                    sess.chat_history = []
                    sess.working_context.clear()
                    sess.context_cache.clear()
                sess.config_digest = digest
                sess.config_summary = "" if route == "general" else chat_service.build_config_summary(
                    vendor=vendor,
                    filename=filename,
                    preview=preview or {},
                    question=chat_service.retrieval_question(question, report_history(sess.chat_history), sess.working_context),
                    max_chars=report_context_budget(question, route, 20000, bool(sess.working_context or report_history(sess.chat_history))),
                )
                detected = chat_service.detect_vendor_from_content(source_text or "")
                sess.vendor = vendor
                sess.filename = filename
                sess.vendor_mismatch = detected if detected and detected != vendor else None

            diagnostics: dict = {}
            ok, reply = chat_service.ask_ai(
                api_key=sess.google_api_key,
                model=model,
                question=question,
                config_summary=sess.config_summary or "",
                vendor=vendor,
                filename=filename,
                chat_history=sess.chat_history if route == "workspace" else report_history(sess.chat_history),
                vendor_mismatch=sess.vendor_mismatch,
                workspace_mode=mode,
                diagnostics=diagnostics,
                working_context=sess.working_context,
                context_route=route,
            )
            elapsed_ms = int((perf_counter() - started) * 1000)
            if ok:
                safe_question = question.replace(sess.google_api_key, "[REDACTED]")
                safe_reply = reply.replace(sess.google_api_key, "[REDACTED]")
                sess.working_context = retain_user_context(sess.working_context, safe_question)
                sess.chat_history.extend([
                    {"role": "user", "content": safe_question},
                    {"role": "assistant", "content": safe_reply},
                ])
                sess.chat_history = sess.chat_history[-20:]
            return respond(
                sess,
                created,
                {
                    "ok": ok,
                    "reply": reply if ok else None,
                    "error": None if ok else reply,
                    "history": sess.chat_history,
                    "vendor_mismatch": _mismatch_message(sess),
                    "diagnostics": {
                        **diagnostics,
                        "latency_ms": elapsed_ms,
                        "context_route": route,
                        "context_chars": len(sess.config_summary or ""),
                        "context_cache_hit": context_hit,
                    },
                    **status(sess, remember),
                },
            )
        finally:
            sess.lock.release()

    @app.route("/api/chat", methods=["DELETE"])
    def chat_clear():
        sess, created, remember = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            hydrate(sess, remember)
            clear_context(sess)
            return respond(sess, created, {"ok": True, "history": [], **status(sess, remember)})
        finally:
            sess.lock.release()
