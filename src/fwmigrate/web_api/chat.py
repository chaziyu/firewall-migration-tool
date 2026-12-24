"""HTTP endpoints for the floating AI configuration assistant."""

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
        response.set_cookie(_SESSION_COOKIE, session_id, httponly=True, samesite="Lax",
                            secure=request.is_secure, path="/")


def _mismatch_message(sess) -> str | None:
    if sess.vendor_mismatch and sess.vendor and sess.vendor_mismatch != sess.vendor:
        return f"Note: Selected vendor indicated {sess.vendor}, while configuration content looks like {sess.vendor_mismatch}."
    return None


def register_chat_routes(app) -> None:
    def active_ctc_key(sess, ctc):
        if not ctc or sess.ctc_identity != ctc.identity:
            return None
        return sess.ctc_api_key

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
        store = chat_service.chat_store
        sess, created = store.get_or_create(request.cookies.get(_SESSION_COOKIE))
        if not created and sess.trusted_credentials != trusted:
            sess, created = store.get_or_create(None)
        sess.trusted_credentials = trusted
        return sess, created, local, remember, ctc

    def clear_context(sess):
        sess.reset_requested.clear()
        sess.chat_history = []
        sess.working_context.clear()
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

        if not remember:
            return ctc
        saved = chat_credentials.load()
        stamp = saved_stamp(saved)
        first = not sess.hydrated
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
            if not first and (old_identity or sess.ctc_api_key):
                sess.chat_history = []
                sess.working_context.clear()
                sess.context_cache.clear()
            sess.ctc_saved_stamp = stamp
        return ctc

    def status(sess, local, remember, ctc):
        from fwmigrate.web_support import chat_credentials, chat_providers
        from fwmigrate.web_support.chat_capabilities import capabilities

        ctc_key = active_ctc_key(sess, ctc)
        ctc_status = {"configured": bool(ctc_key), "source": "session" if ctc_key else None,
                      "masked": "****" if ctc_key else None}
        saved = chat_credentials.load() if remember else {}
        entry = saved.get("ctc")
        ctc_status["remembered"] = bool(ctc and ctc_key and isinstance(entry, dict)
                                        and entry.get("identity") == ctc.identity and entry.get("key") == ctc_key)
        return {"provider": "ctc", "providers": {"ctc": ctc_status},
                "ctc_available": ctc is not None, "ctc_insecure_http": bool(ctc and ctc.insecure_http),
                "ctc_reasoning_effort": chat_providers.effective_reasoning_effort(ctc) if ctc else None,
                "ctc_inference_profile": ("gemma" if ctc.gemma_native else "legacy") if ctc else None,
                "ctc_agent_enabled": bool(ctc and ctc.gemma_native and ctc.agent_enabled),
                "ctc_capabilities": capabilities(ctc) if ctc and ctc.agent_enabled else {},
                "ctc_generation_tokens": ctc.generation_tokens if ctc else None,
                "ctc_detailed_generation_tokens": ctc.detailed_generation_tokens if ctc else None,
                "can_remember": remember, "ctc_import_allowed": remember,
                "ctc_imported": isinstance(saved.get("ctc_config"), dict),
                "key_status": ctc_status}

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
            provider = payload.get("provider", "ctc")
            clearing = request.method == "DELETE" or payload.get("api_key") == "" or payload.get("clear") is True
            if provider != "ctc" or (not ctc and not clearing):
                return respond(sess, created, {"ok": False, "error": "AI provider is unavailable in this deployment."}, 403)
            raw = payload.get("api_key")
            if raw is not None and (not isinstance(raw, str) or len(raw) > 4096 or any(c in raw for c in "\r\n")):
                return respond(sess, created, {"ok": False, "error": "Invalid API credential."}, 400)
            persist = payload.get("remember") is True
            if persist and not remember:
                return respond(sess, created, {"ok": False, "error": "Persistent credentials require authenticated desktop or Local Mode Web on Windows."}, 403)
            clear = clearing
            old = sess.ctc_api_key
            identity = ctc.identity if ctc else ""
            key = None if clear else (raw.strip() if raw is not None else old)
            if raw is None and sess.ctc_identity != identity:
                key = None
            try:
                if remember and (clear or raw is not None or persist):
                    chat_credentials.save(provider, key if persist and not clear else None, identity)
            except OSError:
                return respond(sess, created, {"ok": False, "error": "Could not update Windows credential storage."}, 500)
            if raw is not None or old != key:
                clear_context(sess)
            sess.ctc_api_key = key
            sess.ctc_identity = identity
            if remember:
                sess.ctc_saved_stamp = saved_stamp(chat_credentials.load())
            return respond(sess, created, {"ok": True, **status(sess, local, remember, ctc)})
        finally:
            sess.lock.release()

    @app.route("/api/chat/provisioning", methods=["POST", "DELETE"])
    def chat_provisioning():
        from fwmigrate.web_support import chat_credentials, chat_providers

        sess, created, local, remember, ctc = context()
        if not remember:
            return respond(sess, created, {"ok": False, "error": "Provider import requires authenticated local Windows access."}, 403)
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            ctc = hydrate(sess, remember, ctc)
            if request.method == "DELETE":
                try:
                    chat_credentials.remove_provisioning()
                except OSError:
                    return respond(sess, created, {"ok": False, "error": "Could not remove local provider settings."}, 500)
                sess.ctc_api_key = None
                sess.ctc_identity = ""
                ctc = chat_providers.ctc_provider()
            else:
                if not request.is_json or not request.content_length or request.content_length > 16384:
                    return respond(sess, created, {"ok": False, "error": "Select a JSON provisioning file up to 16 KB."}, 400)
                try:
                    metadata, imported, key = chat_providers.parse_provisioning(request.get_json(silent=True))
                    effective = chat_providers.ctc_provider(metadata)
                    if effective != imported:
                        raise ValueError("Remove conflicting CTC environment overrides before importing.")
                except ValueError as exc:
                    return respond(sess, created, {"ok": False, "error": str(exc)}, 400)
                try:
                    chat_credentials.save_provisioning(metadata, key, imported.identity)
                except OSError:
                    return respond(sess, created, {"ok": False, "error": "Could not protect provider settings using Windows DPAPI."}, 500)
                ctc = imported
                sess.ctc_api_key = key
                sess.ctc_identity = imported.identity
            if remember:
                sess.ctc_saved_stamp = saved_stamp(chat_credentials.load())
            sess.chat_history = []
            sess.working_context.clear()
            sess.context_cache.clear()
            sess.config_summary = None
            sess.config_digest = None
            return respond(sess, created, {"ok": True, **status(sess, local, remember, ctc)})
        finally:
            sess.lock.release()

    @app.route("/api/chat/test", methods=["POST"])
    def chat_test():
        from fwmigrate.web_support import chat_providers

        sess, created, local, remember, ctc = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            ctc = hydrate(sess, remember, ctc)
            payload = request.get_json(silent=True) or {}
            if not isinstance(payload, dict):
                return respond(sess, created, {"ok": False, "error": "Invalid request."}, 400)
            provider = payload.get("provider", "ctc")
            raw = payload.get("api_key")
            if raw is not None and (not isinstance(raw, str) or len(raw) > 4096 or any(c in raw for c in "\r\n")):
                return respond(sess, created, {"ok": False, "error": "Invalid API credential."}, 400)
            if provider != "ctc" or not ctc:
                return respond(sess, created, {"ok": False, "error": "Provider unavailable."}, 403)
            try:
                key = raw or active_ctc_key(sess, ctc)
                if not key:
                    return respond(sess, created, {"ok": False, "error": "Enter an authorized CTC token."}, 400)
                if ctc.gemma_native and payload.get("capabilities") is True:
                    from fwmigrate.web_support.chat_capabilities import probe_capabilities

                    checks = probe_capabilities(ctc, key)
                    data = {"ok": checks["connection"], "capabilities": checks,
                            "message": "Capability probe completed."}
                    if not checks["connection"]:
                        data["error"] = checks.get("error", "Capability probe failed.")
                else:
                    chat_providers.call_ctc(provider=ctc, api_key=key,
                                            messages=[{"role": "user", "content": "Reply OK."}], max_tokens=16)
                    data = {"ok": True, "message": "Connection verified."}
            except Exception as exc:
                data = {"ok": False, "error": chat_providers.provider_error(exc)}
            return respond(sess, created, data)
        finally:
            sess.lock.release()

    @app.route("/api/chat", methods=["POST"])
    def chat_ask():
        from fwmigrate.web_support import chat_service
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
        sess, created, local, remember, ctc = context()
        if not sess.lock.acquire(blocking=False):
            return busy(sess, created)
        try:
            ctc = hydrate(sess, remember, ctc)
            if payload.get("provider", "ctc") != "ctc":
                return respond(sess, created, {"ok": False, "error": "AI provider changed. Reopen chat settings before sending.",
                                              **status(sess, local, remember, ctc)}, 409)
            started = perf_counter()
            context_hit = False
            evidence_tools = None
            base_budget = ctc.context_chars if ctc else chat_service.DEFAULT_SUMMARY_CHARS
            workspace_mode = payload.get("workspace_mode")
            route = "workspace" if workspace_mode is not None else context_route(question)
            context_budget = report_context_budget(question, route, base_budget, bool(sess.working_context))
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
                    sess.working_context.clear()
                    sess.context_cache.clear()
                    sess.vendor_mismatch = None
                sess.config_digest = identity
                sess.config_summary = summary
                sess.vendor, sess.filename = "firewall", "workspace"
                vendor, filename = "firewall", "workspace"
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
                if identity != sess.config_digest:
                    sess.chat_history = []
                    sess.working_context.clear()
                    sess.context_cache.clear()
                sess.config_digest = identity
                sess.vendor, sess.filename = vendor, filename
                sess.vendor_mismatch = None
                focus = chat_service.retrieval_question(question, report_history(sess.chat_history), sess.working_context)
                cache_key = sha256(json.dumps([route, focus, context_budget]).encode()).hexdigest()
                summary = sess.context_cache.get(cache_key)
                if route == "general":
                    # Still resolve/authorize the active source; skip report and simulator work.
                    summary = ""
                elif summary is not None:
                    context_hit = True
                    sess.context_cache.move_to_end(cache_key)
                else:
                    from fwmigrate.web_support.chat_analysis import build_analysis_evidence

                    deps = build_app_dependencies(use_cache=True)
                    service = SourcePreviewService(deps)
                    report = service.build_preview(entry, defer_details=True)
                    sections = report.get("sections") or {}
                    deferred = report.get("deferred_sections") or {}
                    report["sections"], report["deferred_sections"] = sections, deferred
                    loaded = 0
                    section_limit = 6 if context_budget >= 40000 else 4
                    for key in chat_service.context_sections(focus):
                        if loaded >= section_limit:
                            break
                        if deferred.get(key) and is_supported_preview_section(vendor, key):
                            try:
                                if (entry.cache_key and deps.analysis_cache is not None
                                        and key in {"policies", "security_rules", "addresses", "address_groups", "services", "service_groups"}):
                                    result = deps.analysis_cache.get_or_build_derived(
                                        *entry.cache_key, f"chat.section.{key}",
                                        lambda: service.build_section(entry, key),
                                    )
                                else:
                                    result = service.build_section(entry, key)
                                if isinstance(result.get("rows"), list):
                                    sections[key] = result["rows"]
                                    deferred.pop(key, None)
                                    loaded += 1
                            except (ValueError, KeyError):
                                # Retain deferred coverage indicator on failure.
                                continue
                    analysis_evidence = build_analysis_evidence(entry, deps, sections, focus)
                    summary = chat_service.build_config_summary(vendor=vendor, filename=filename,
                                                                preview=report, question=focus,
                                                                analysis_evidence=analysis_evidence,
                                                                context_chars=context_budget)
                    sess.context_cache[cache_key] = summary
                    while len(sess.context_cache) > 4:
                        sess.context_cache.popitem(last=False)
                sess.config_summary = summary
                if ctc and ctc.gemma_native and ctc.agent_enabled and route == "comprehensive":
                    from fwmigrate.web_support.chat_capabilities import capabilities

                    if capabilities(ctc).get("tools_verified"):
                        from fwmigrate.web_support.chat_agent import EvidenceTools

                        evidence_tools = EvidenceTools(entry, build_app_dependencies(use_cache=True), focus)
            elif preview is not None:
                # Legacy callers may supply a structured preview. Fingerprint the
                # whole legacy input, not the question-dependent context.
                digest = sha256(json.dumps([vendor, filename, preview, source_text], sort_keys=True,
                                           ensure_ascii=False).encode("utf-8")).hexdigest()
                if sess.config_digest != digest:
                    sess.chat_history = []
                    sess.working_context.clear()
                    sess.context_cache.clear()
                sess.config_digest = digest
                sess.config_summary = "" if route == "general" else chat_service.build_config_summary(
                    vendor=vendor, filename=filename, preview=preview,
                    question=chat_service.retrieval_question(question, report_history(sess.chat_history), sess.working_context),
                    context_chars=context_budget, source_verified=False)
                sess.vendor, sess.filename = vendor, filename
                detected = chat_service.detect_vendor_from_content(source_text or "")
                sess.vendor_mismatch = detected if detected and detected != vendor else None
            elif source_text or sess.vendor != vendor or sess.filename != filename:
                return respond(sess, created, {"ok": False, "error": "No active firewall configuration context provided."}, 404)
            else:
                # Do not reuse a previous question's focused evidence for a new question.
                return respond(sess, created, {"ok": False, "error": "Source evidence is required for this question."}, 400)
            if not sess.config_summary and route != "general":
                return respond(sess, created, {"ok": False, "error": "No active firewall configuration context provided."}, 404)
            context_ms = (perf_counter() - started) * 1000
            inference_started = perf_counter()
            args = dict(question=question, config_summary=sess.config_summary, vendor=vendor, filename=filename,
                        chat_history=sess.chat_history if route == "workspace" else report_history(sess.chat_history),
                        vendor_mismatch=sess.vendor_mismatch, working_context=sess.working_context,
                        context_route=route)
            if workspace_mode is not None:
                args["workspace_mode"] = workspace_mode
            if not ctc or sess.ctc_identity != ctc.identity:
                return respond(sess, created, {"ok": False, "error": "CTC AI is unavailable or its configuration changed."}, 403)
            diagnostics = {}
            if evidence_tools is not None:
                args["evidence_tools"] = evidence_tools
            ok, reply = chat_service.ask_ctc(provider=ctc, api_key=active_ctc_key(sess, ctc),
                                             diagnostics=diagnostics, **args)
            inference_ms = (perf_counter() - inference_started) * 1000
            if workspace_mode is None and route != "general":
                # Even a failed completion must not lose user-provided topology.
                # Never retain the active credential if pasted accidentally.
                active = active_ctc_key(sess, ctc)
                safe_question = question.replace(active, "[REDACTED]") if active else question
                sess.working_context = retain_user_context(sess.working_context, safe_question)
            if ok:
                # A provider must never echo the active credential into chat history.
                active_key = active_ctc_key(sess, ctc)
                if active_key:
                    reply = reply.replace(active_key, "[REDACTED]")
                if diagnostics.get("truncated"):
                    reply += "\n\n[Response truncated at the model generation limit.]"
                safe_question = question.replace(active_key, "[REDACTED]") if active_key else question
                turn = [{"role": "user", "content": safe_question}, {"role": "assistant", "content": reply}]
                if route == "general":
                    for message in turn:
                        message["context_route"] = "general"
                sess.chat_history.extend(turn)
                sess.chat_history = sess.chat_history[-20:]
            if sess.reset_requested.is_set():
                clear_context(sess)
                return respond(sess, created, {"ok": False, "error": "Configuration changed; start a new conversation."}, 409)
            return respond(sess, created, {"ok": ok, "reply": reply, "history": sess.chat_history,
                                          "vendor_mismatch": _mismatch_message(sess),
                                          "timing": {"context_ms": round(context_ms), "inference_ms": round(inference_ms),
                                                     "total_ms": round((perf_counter() - started) * 1000),
                                                     "context_chars": len(sess.config_summary), "context_cache_hit": context_hit,
                                                     "context_route": route, "context_budget_chars": context_budget if route != "workspace" else None,
                                                     **diagnostics},
                                          **status(sess, local, remember, ctc)})
        finally:
            sess.lock.release()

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
