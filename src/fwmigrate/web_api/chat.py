"""HTTP endpoints for the floating AI configuration assistant."""

from __future__ import annotations

from hashlib import sha256
import json
import secrets
import threading
from time import perf_counter

from flask import g, jsonify, make_response, request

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
    lan_test_mode = (app.config.get("WEB_MODE") == "public"
                     and app.config.get("LAN_LAB_MODE") is True
                     and app.config.get("LAN_CTC_TEST_MODE") is True)
    # Separate store prevents a cookie from unlocking a local/desktop chat session.
    if lan_test_mode:
        from fwmigrate.web_support.chat_service import ChatSessionStore
        lan_store = ChatSessionStore()
    else:
        lan_store = None

    # One process-local provider, never persisted or returned to clients.
    shared_lock = threading.Lock()
    shared_profile = (0, None, None)

    def matches_capability(config_key, header):
        expected = app.config.get(config_key)
        supplied = request.headers.get(header, "")
        return bool(lan_test_mode and isinstance(expected, str) and len(expected) == 43
                    and supplied.isascii() and secrets.compare_digest(supplied, expected))

    def trusted_lan_host():
        return matches_capability("LAN_CTC_HOST_TOKEN", "X-FWMigrate-LAN-CTC-Host")

    def trusted_lan_test():
        return trusted_lan_host() or matches_capability("LAN_CTC_TEST_TOKEN", "X-FWMigrate-LAN-CTC")

    def replace_shared_profile(provider, key):
        nonlocal shared_profile
        with shared_lock:
            shared_profile = (shared_profile[0] + 1, provider, key)

    def hydrate_shared(sess):
        with shared_lock:
            revision, provider, key = shared_profile
        # Snapshot inside the session lock: rotations affect subsequent requests;
        # already admitted inference may finish with its original credential.
        g.lan_ctc_key = key
        if sess.ctc_test_revision != revision:
            sess.ctc_test_revision = revision
            sess.provider = "ctc"
            sess.ctc_identity = provider.identity if provider else ""
            sess.chat_history = []
            sess.context_cache.clear()
            sess.config_summary = None
            sess.config_digest = None
        return provider

    def active_ctc_key(sess, ctc):
        if not ctc or sess.ctc_identity != ctc.identity:
            return None
        return g.get("lan_ctc_key") if trusted_lan_test() else sess.ctc_api_key

    # The native launcher authenticates desktop requests before Flask. Local
    # browser persistence requires the separate ephemeral launch capability.
    def trusted_local():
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
        if lan_test_mode and not trusted_lan_test():
            response = jsonify({"ok": False, "error": "Open the authorized LAN CTC test link to access AI."})
            response.headers["Cache-Control"] = "no-store"
            return response, 403
        if live_device_access_allowed(app):
            if app.config.get("LOCAL_AI_TOKEN") and not trusted_local():
                return jsonify({"ok": False, "error": "Open the browser launched by Local Mode Web.bat to access AI settings."}), 403
        return None

    def saved_stamp(saved):
        return sha256(json.dumps([saved.get("ctc"), saved.get("ctc_config"), saved.get("ctc_revision")],
                                 sort_keys=True).encode("utf-8")).hexdigest()

    # Lazy imports preserve the desktop startup path.
    def context():
        from fwmigrate.web_support import chat_credentials, chat_providers, chat_service

        local = live_device_access_allowed(app)
        trusted = trusted_local()
        remember = trusted and chat_credentials.available()
        saved = chat_credentials.load() if remember else {}
        imported = saved.get("ctc_config")
        ctc = chat_providers.ctc_provider(imported if isinstance(imported, dict) else None) if local else None
        store = lan_store if trusted_lan_test() else chat_service.chat_store
        sess, created = store.get_or_create(request.cookies.get(_SESSION_COOKIE))
        if not created and sess.trusted_credentials != trusted:
            sess, created = store.get_or_create(None)
        sess.trusted_credentials = trusted
        return sess, created, local, remember, ctc

    def clear_context(sess):
        sess.reset_requested.clear()
        sess.chat_history = []
        sess.config_summary = None
        sess.config_digest = None
        sess.context_cache.clear()
        sess.vendor = None
        sess.filename = None
        sess.vendor_mismatch = None

    def source_identity(vendor, digest, evidence_id, filename):
        return sha256(json.dumps([vendor, digest, evidence_id, filename]).encode()).hexdigest()

    def hydrate(sess, remember, ctc):
        if sess.reset_requested.is_set():
            clear_context(sess)
        from fwmigrate.web_support import chat_credentials

        if trusted_lan_test():
            return hydrate_shared(sess)
        if not remember:
            return ctc
        saved = chat_credentials.load()
        stamp = saved_stamp(saved)
        first = not sess.hydrated
        if first:
            entry = saved.get("gemini")
            if isinstance(entry, dict) and entry.get("identity") == "gemini":
                key = entry.get("key")
                if isinstance(key, str) and key:
                    sess.gemini_api_key = key
            if saved.get("selected") == "ctc":
                sess.provider = "ctc"
            sess.hydrated = True
        if first or stamp != sess.ctc_saved_stamp:
            entry = saved.get("ctc")
            old_identity = sess.ctc_identity
            sess.ctc_api_key = None
            sess.ctc_identity = ""
            if ctc and isinstance(entry, dict) and entry.get("identity") == ctc.identity:
                key = entry.get("key")
                if isinstance(key, str) and key:
                    sess.ctc_api_key = key
                    sess.ctc_identity = ctc.identity
            if not first:
                if saved.get("selected") == "ctc" and sess.ctc_api_key:
                    sess.provider = "ctc"
                elif sess.provider == "ctc" and not sess.ctc_api_key and saved.get("selected") == "gemini":
                    sess.provider = "gemini"
                if old_identity or sess.ctc_api_key:
                    sess.chat_history = []
            sess.ctc_saved_stamp = stamp
        return ctc

    def status(sess, local, remember, ctc):
        from fwmigrate.web_support import chat_credentials, chat_service

        gemini = chat_service.get_api_key_status(sess.gemini_api_key, allow_env_fallback=local)
        ctc_key = active_ctc_key(sess, ctc)
        ctc_status = {"configured": bool(ctc_key), "source": ("host" if trusted_lan_test() else "session") if ctc_key else None,
                      "masked": "****" if ctc_key else None}
        saved = chat_credentials.load() if remember else {}
        for name, value, identity in (("gemini", gemini, "gemini"), ("ctc", ctc_status, ctc.identity if ctc else None)):
            entry = saved.get(name)
            value["remembered"] = bool(identity and isinstance(entry, dict) and entry.get("identity") == identity
                                       and entry.get("key") == getattr(sess, name + "_api_key"))
        return {"provider": sess.provider, "providers": {"gemini": gemini, "ctc": ctc_status},
                "ctc_available": ctc is not None, "ctc_insecure_http": bool(ctc and ctc.insecure_http),
                "can_remember": remember, "ctc_import_allowed": remember or trusted_lan_host(),
                "ctc_imported": isinstance(saved.get("ctc_config"), dict) or (trusted_lan_test() and ctc is not None),
                "lan_ctc_test": trusted_lan_test(), "lan_ctc_host": trusted_lan_host(),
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
            ctc = hydrate(sess, remember, ctc)
            # UI restores only the conversation for its exact active source. The
            # cookie is the session boundary; this fingerprint only scopes history.
            matches = True
            if request.args.get("scope") == "source":
                vendor = request.args.get("vendor")
                filename = request.args.get("filename")
                digest = request.args.get("source_digest")
                evidence_id = request.args.get("evidence_id")
                matches = bool(vendor and filename and digest and evidence_id and
                               sess.config_digest == source_identity(vendor, digest, evidence_id, filename))
            elif request.args.get("scope") == "workspace":
                from fwmigrate.web_support.workspace_chat import workspace_identity
                try:
                    matches = sess.config_digest == workspace_identity(request.args.get("workspace_mode"),
                                                                        request.args.get("context_revision"))
                except ValueError:
                    return respond(sess, created, {"ok": False, "error": "Invalid AI workspace scope."}, 400)
            return respond(sess, created, {"history": sess.chat_history if matches else [],
                                          "vendor_mismatch": _mismatch_message(sess) if matches else None,
                                          "context_digest": sess.config_digest if matches else None,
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
            ctc = hydrate(sess, remember, ctc)
            provider = payload.get("provider", "gemini" if request.path.endswith("/key") else sess.provider)
            clearing = request.method == "DELETE" or payload.get("api_key") == "" or payload.get("clear") is True
            if provider not in ("gemini", "ctc") or (provider == "ctc" and not ctc and not clearing):
                return respond(sess, created, {"ok": False, "error": "AI provider is unavailable in this deployment."}, 403)
            raw = payload.get("api_key")
            if raw is not None and (not isinstance(raw, str) or len(raw) > 4096 or any(c in raw for c in "\r\n")):
                return respond(sess, created, {"ok": False, "error": "Invalid API credential."}, 400)
            persist = payload.get("remember") is True
            if persist and not remember:
                return respond(sess, created, {"ok": False, "error": "Persistent credentials require authenticated desktop or Local Mode Web on Windows."}, 403)
            if trusted_lan_test() and provider == "ctc":
                if raw is not None or clearing:
                    return respond(sess, created, {"ok": False, "error": "The shared CTC credential is managed by the host."}, 403)
                if sess.provider != provider:
                    sess.chat_history = []
                sess.provider = provider
                return respond(sess, created, {"ok": True, **status(sess, local, remember, ctc)})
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
            if remember:
                sess.ctc_saved_stamp = saved_stamp(chat_credentials.load())
            return respond(sess, created, {"ok": True, **status(sess, local, remember, ctc)})
        finally:
            sess.lock.release()

    @app.route("/api/chat/provisioning", methods=["POST", "DELETE"])
    def chat_provisioning():
        from fwmigrate.web_support import chat_credentials, chat_providers

        sess, created, local, remember, ctc = context()
        temporary = trusted_lan_host()
        if not remember and not temporary:
            return respond(sess, created, {"ok": False, "error": "Provider import requires authenticated local Windows access or authorized LAN test mode."}, 403)
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            ctc = hydrate(sess, remember, ctc)
            if request.method == "DELETE":
                if temporary:
                    replace_shared_profile(None, None)
                else:
                    try:
                        chat_credentials.remove_provisioning()
                    except OSError:
                        return respond(sess, created, {"ok": False, "error": "Could not remove local provider settings."}, 500)
                sess.provider = "gemini"
                sess.ctc_api_key = None
                sess.ctc_identity = ""
                ctc = None if temporary else chat_providers.ctc_provider()
            else:
                if not request.is_json or not request.content_length or request.content_length > 16384:
                    return respond(sess, created, {"ok": False, "error": "Select a JSON provisioning file up to 16 KB."}, 400)
                try:
                    metadata, imported, key = chat_providers.parse_provisioning(request.get_json(silent=True))
                    effective = imported if temporary else chat_providers.ctc_provider(metadata)
                    if effective != imported:
                        raise ValueError("Remove conflicting CTC environment overrides before importing.")
                except ValueError as exc:
                    return respond(sess, created, {"ok": False, "error": str(exc)}, 400)
                if temporary:
                    replace_shared_profile(imported, key)
                else:
                    try:
                        chat_credentials.save_provisioning(metadata, key, imported.identity)
                    except OSError:
                        return respond(sess, created, {"ok": False, "error": "Could not protect provider settings using Windows DPAPI."}, 500)
                ctc = imported
                sess.provider = "ctc"
                if not temporary:
                    sess.ctc_api_key = key
                    sess.ctc_identity = imported.identity
            if temporary:
                ctc = hydrate_shared(sess)
            if remember:
                sess.ctc_saved_stamp = saved_stamp(chat_credentials.load())
            sess.chat_history = []
            sess.context_cache.clear()
            sess.config_summary = None
            sess.config_digest = None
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
            ctc = hydrate(sess, remember, ctc)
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
                    if trusted_lan_test() and raw is not None:
                        return respond(sess, created, {"ok": False, "error": "The shared CTC credential is managed by the host."}, 403)
                    key = raw or active_ctc_key(sess, ctc)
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

        browser_context = (app.config.get("BROWSER_LOCAL_RUNTIME") is True
                           and request.path == "/api/chat/browser-context")
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"ok": False, "error": "Request body must be a JSON object."}), 400
        if browser_context and (payload.get("provider") != "ctc" or any(key in payload for key in ("api_key", "source_text", "preview"))):
            return jsonify({"ok": False, "error": "Browser AI requires current source evidence or bounded workspace metadata."}), 400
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
            ctc = hydrate(sess, remember, ctc)
            if not browser_context and payload.get("provider", sess.provider) != sess.provider:
                return respond(sess, created, {"ok": False, "error": "AI provider changed. Reopen chat settings before sending.",
                                              **status(sess, local, remember, ctc)}, 409)
            started = perf_counter()
            context_hit = False
            workspace_mode = payload.get("workspace_mode")
            browser_scope = None
            if workspace_mode is not None:
                from fwmigrate.web_support.workspace_chat import workspace_identity, workspace_summary
                if request.content_length and request.content_length > 32768:
                    return respond(sess, created, {"ok": False, "error": "AI workspace request too large."}, 413)
                # Non-report modes never resolve or accept source evidence, raw CLI, or previews.
                if any(key in payload for key in ("source", "source_digest", "evidence_id", "source_text", "preview")):
                    return respond(sess, created, {"ok": False, "error": "Source evidence is not allowed for this AI workspace."}, 400)
                try:
                    identity = workspace_identity(workspace_mode, payload.get("context_revision"))
                    summary = workspace_summary(workspace_mode, payload.get("context", {}))
                except ValueError as exc:
                    return respond(sess, created, {"ok": False, "error": str(exc)}, 400)
                if identity != sess.config_digest or summary != sess.config_summary:
                    sess.chat_history = []
                    sess.context_cache.clear()
                    sess.vendor_mismatch = None
                sess.config_digest = identity
                sess.config_summary = summary
                sess.vendor, sess.filename = "firewall", "workspace"
                vendor, filename = "firewall", "workspace"
                if browser_context:
                    browser_scope = ["workspace", workspace_mode, payload.get("context_revision")]
            elif payload.get("source_digest") or isinstance(payload.get("source"), dict):
                from fwmigrate.application.errors import SourceCacheExpired, ValidationError
                from fwmigrate.application.source.preview import SourcePreviewService, is_supported_preview_section
                from fwmigrate.web_support.request_source import analyze_request_source, build_app_dependencies

                try:
                    entry = analyze_request_source(payload, vendor, use_cache=True)
                except SourceCacheExpired:
                    return respond(sess, created, {"ok": False, "error": "Source cache expired. Reload the source.",
                                                  "code": "chat_source_expired"}, 410)
                except (ValueError, ValidationError, KeyError):
                    return respond(sess, created, {"ok": False, "error": "Could not resolve active source evidence."}, 400)
                # Resolve and authorize on every request, even when the chat summary is cached.
                identity = source_identity(vendor, entry.source_digest, entry.evidence_id, filename)
                if browser_context:
                    browser_scope = ["source", vendor, filename, entry.source_digest, entry.evidence_id]
                if identity != sess.config_digest:
                    sess.chat_history = []
                    sess.context_cache.clear()
                sess.config_digest = identity
                sess.vendor, sess.filename = vendor, filename
                sess.vendor_mismatch = None
                cache_key = sha256(question.encode()).hexdigest()
                summary = sess.context_cache.get(cache_key)
                if summary is not None:
                    context_hit = True
                    sess.context_cache.move_to_end(cache_key)
                else:
                    service = SourcePreviewService(build_app_dependencies(use_cache=True))
                    report = service.build_preview(entry, defer_details=True)
                    sections = report.get("sections") or {}
                    deferred = report.get("deferred_sections") or {}
                    report["sections"], report["deferred_sections"] = sections, deferred
                    loaded = 0
                    for key in chat_service.context_sections(question):
                        if loaded >= 4:
                            break
                        if deferred.get(key) and is_supported_preview_section(vendor, key):
                            try:
                                result = service.build_section(entry, key)
                                if isinstance(result.get("rows"), list):
                                    sections[key] = result["rows"]
                                    deferred.pop(key, None)
                                    loaded += 1
                            except (ValueError, KeyError):
                                # Retain deferred coverage indicator on failure.
                                continue
                    summary = chat_service.build_config_summary(vendor=vendor, filename=filename,
                                                                preview=report, question=question)
                    sess.context_cache[cache_key] = summary
                    while len(sess.context_cache) > 4:
                        sess.context_cache.popitem(last=False)
                sess.config_summary = summary
            elif preview is not None:
                # Legacy callers may supply a structured preview. Fingerprint the
                # whole legacy input, not the question-dependent context.
                digest = sha256(json.dumps([vendor, filename, preview, source_text], sort_keys=True,
                                           ensure_ascii=False).encode("utf-8")).hexdigest()
                if sess.config_digest != digest:
                    sess.chat_history = []
                    sess.context_cache.clear()
                sess.config_digest = digest
                sess.config_summary = chat_service.build_config_summary(vendor=vendor, filename=filename,
                                                                        preview=preview, question=question)
                sess.vendor, sess.filename = vendor, filename
                detected = chat_service.detect_vendor_from_content(source_text or "")
                sess.vendor_mismatch = detected if detected and detected != vendor else None
            elif source_text or sess.vendor != vendor or sess.filename != filename:
                return respond(sess, created, {"ok": False, "error": "No active firewall configuration context provided."}, 404)
            else:
                # Do not reuse a previous question's focused evidence for a new question.
                return respond(sess, created, {"ok": False, "error": "Source evidence is required for this question."}, 400)
            if not sess.config_summary:
                return respond(sess, created, {"ok": False, "error": "No active firewall configuration context provided."}, 404)
            context_ms = (perf_counter() - started) * 1000
            if browser_context:
                if browser_scope is None:
                    return respond(sess, created, {"ok": False, "error": "Current source evidence is required."}, 400)
                prompt = chat_service.build_system_prompt(config_summary=sess.config_summary, vendor=vendor, filename=filename,
                                                          vendor_mismatch=sess.vendor_mismatch, workspace_mode=workspace_mode or "report")
                return respond(sess, created, {"ok": True, "system_prompt": prompt, "scope": browser_scope,
                                              "max_tokens": chat_service.output_token_budget(question),
                                              "context_ms": round(context_ms), "context_chars": len(sess.config_summary),
                                              "context_cache_hit": context_hit, "vendor_mismatch": _mismatch_message(sess)})
            inference_started = perf_counter()
            args = dict(question=question, config_summary=sess.config_summary, vendor=vendor, filename=filename,
                        chat_history=sess.chat_history, vendor_mismatch=sess.vendor_mismatch)
            if workspace_mode is not None:
                args["workspace_mode"] = workspace_mode
            if sess.provider == "ctc":
                if not ctc or sess.ctc_identity != ctc.identity:
                    return respond(sess, created, {"ok": False, "error": "CTC AI is unavailable or its configuration changed."}, 403)
                ok, reply = chat_service.ask_ctc(provider=ctc, api_key=active_ctc_key(sess, ctc), **args)
            else:
                ok, reply = chat_service.ask_gemini(api_key_override=sess.gemini_api_key,
                                                   allow_env_fallback=local, **args)
            inference_ms = (perf_counter() - inference_started) * 1000
            if ok:
                # A provider must never echo the active credential into chat history.
                active_key = active_ctc_key(sess, ctc) if sess.provider == "ctc" else chat_service._resolve_api_key(
                    sess.gemini_api_key, allow_env_fallback=local)[0]
                if active_key:
                    reply = reply.replace(active_key, "[REDACTED]")
                sess.chat_history.extend([{"role": "user", "content": question},
                                          {"role": "assistant", "content": reply}])
                sess.chat_history = sess.chat_history[-20:]
            if sess.reset_requested.is_set():
                clear_context(sess)
                return respond(sess, created, {"ok": False, "error": "Configuration changed; start a new conversation."}, 409)
            return respond(sess, created, {"ok": ok, "reply": reply, "history": sess.chat_history,
                                          "vendor_mismatch": _mismatch_message(sess),
                                          "timing": {"context_ms": round(context_ms), "inference_ms": round(inference_ms),
                                                     "total_ms": round((perf_counter() - started) * 1000),
                                                     "context_chars": len(sess.config_summary), "context_cache_hit": context_hit},
                                          **status(sess, local, remember, ctc)})
        finally:
            sess.lock.release()

    # The static browser adapter is the only caller that enables this route.
    # It prepares bounded context locally, never performs inference.
    if app.config.get("BROWSER_LOCAL_RUNTIME") is True:
        app.add_url_rule("/api/chat/browser-context", "browser_chat_context", chat_ask, methods=["POST"])

    @app.route("/api/chat", methods=["DELETE"])
    def chat_clear():
        workspace_reset = request.args.get("workspace_reset") == "1"
        if workspace_reset and not request.cookies.get(_SESSION_COOKIE):
            return jsonify({"ok": True})
        sess, created, local, remember, ctc = context()
        if not sess.lock.acquire(blocking=False):
            if workspace_reset:
                # Do not block file upload on long-running inference. The active
                # request or next locked chat operation discards the old context.
                sess.reset_requested.set()
                return respond(sess, created, {"ok": True}, 202)
            return busy(sess, created)
        try:
            clear_context(sess)
            return respond(sess, created, {"ok": True})
        finally:
            sess.lock.release()
