"""FastAPI router for the local/desktop Google AI (Gemini) configuration assistant."""

from __future__ import annotations

from hashlib import sha256
import json
import secrets
from time import perf_counter
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from fwmigrate.web_support.asgi_transport import error_json
from fwmigrate.web_support.request_controls import is_live_access_allowed

router = APIRouter()
_SESSION_COOKIE = "fwmigrate_chat_sid"


class ChatPayload(BaseModel):
    model_config = ConfigDict(extra="allow")


def _live_allowed(request: Request) -> bool:
    remote_addr = request.client.host if request.client else None
    host_header = request.headers.get("host") or request.url.netloc
    return is_live_access_allowed(
        request.app.state.config, remote_addr=remote_addr, host_url=f"{request.url.scheme}://{host_header}/",
    )


def _trusted_local(request: Request) -> bool:
    if not _live_allowed(request):
        return False
    if request.scope.get("fwmigrate.authenticated_desktop") is True:
        return True
    expected = request.app.state.config.get("LOCAL_AI_TOKEN")
    supplied = request.headers.get("x-fwmigrate-local-ai", "")
    return bool(expected and supplied.isascii() and secrets.compare_digest(supplied, expected))


def _saved_stamp(saved: dict[str, Any]) -> str:
    return sha256(json.dumps([saved.get("google_ai"), saved.get("google_revision")], sort_keys=True).encode("utf-8")).hexdigest()


def _source_identity(vendor: str, digest: str, evidence_id: str, filename: str) -> str:
    return sha256(json.dumps([vendor, digest, evidence_id, filename]).encode()).hexdigest()


def _clear_context(sess) -> None:
    sess.reset_requested.clear()
    sess.chat_history = []
    sess.working_context.clear()
    sess.config_summary = None
    sess.config_digest = None
    sess.context_cache.clear()
    sess.vendor = None
    sess.filename = None
    sess.vendor_mismatch = None


def _mismatch_message(sess) -> str | None:
    if sess.vendor_mismatch and sess.vendor and sess.vendor_mismatch != sess.vendor:
        return f"Note: Selected vendor indicated {sess.vendor}, while configuration content looks like {sess.vendor_mismatch}."
    return None


def _context(request: Request):
    from fwmigrate.web_support import chat_credentials, chat_service

    trusted = _trusted_local(request)
    remember = trusted and chat_credentials.available()
    sess, created = chat_service.chat_store.get_or_create(request.cookies.get(_SESSION_COOKIE))
    if not created and sess.trusted_credentials != trusted:
        sess, created = chat_service.chat_store.get_or_create(None)
    sess.trusted_credentials = trusted
    return sess, created, remember


def _guard(request: Request):
    if _live_allowed(request) and request.app.state.config.get("LOCAL_AI_TOKEN") and not _trusted_local(request):
        return JSONResponse(status_code=403, content={"ok": False, "error": "Open the browser launched by Local Mode Web.bat to access AI settings."})
    return None


def _hydrate(sess, remember: bool) -> None:
    from fwmigrate.web_support import chat_credentials, chat_providers

    if sess.reset_requested.is_set():
        _clear_context(sess)
    if not remember:
        sess.google_model = sess.google_model or chat_providers.DEFAULT_MODEL
        sess.google_models = sess.google_models or list(chat_providers.FALLBACK_MODELS)
        return
    saved = chat_credentials.load()
    stamp = _saved_stamp(saved)
    first = not sess.hydrated
    sess.hydrated = True
    if first or stamp != sess.google_saved_stamp:
        entry = saved.get("google_ai")
        had_key = bool(sess.google_api_key)
        sess.google_api_key = None
        sess.google_model = chat_providers.DEFAULT_MODEL
        sess.google_models = sess.google_models or list(chat_providers.FALLBACK_MODELS)
        if isinstance(entry, dict):
            try:
                sess.google_api_key = chat_providers.validate_api_key(entry.get("api_key"))
                sess.google_model = chat_providers.validate_model(entry.get("model") or chat_providers.DEFAULT_MODEL)
            except ValueError:
                pass
        if not first and had_key != bool(sess.google_api_key):
            sess.chat_history = []
            sess.working_context.clear()
            sess.context_cache.clear()
        sess.google_saved_stamp = stamp


def _status(sess, remember: bool) -> dict[str, Any]:
    from fwmigrate.web_support import chat_providers

    return {
        "provider": "google_ai",
        "configured": bool(sess.google_api_key),
        "model": sess.google_model or chat_providers.DEFAULT_MODEL,
        "models": sess.google_models or list(chat_providers.FALLBACK_MODELS),
        "can_remember": remember,
    }


def _respond(request: Request, sess, created: bool, data: dict[str, Any], code: int = 200) -> JSONResponse:
    response = JSONResponse(status_code=code, content=data, headers={"Cache-Control": "no-store"})
    if created:
        response.set_cookie(
            _SESSION_COOKIE, sess.session_id, httponly=True, samesite="Lax",
            secure=(request.url.scheme == "https"), path="/",
        )
    return response


def _busy(request: Request, sess, created: bool) -> JSONResponse:
    return _respond(request, sess, created, {"ok": False, "error": "AI chat is busy. Retry when the request finishes."}, 409)


@router.get("/api/chat")
async def chat_state(
    request: Request, scope: str = "", vendor: str = "", source_digest: str = "",
    evidence_id: str = "", filename: str = "", workspace_mode: str = "",
):
    denied = _guard(request)
    if denied is not None:
        return denied
    sess, created, remember = _context(request)
    if not sess.lock.acquire(blocking=False):
        return _busy(request, sess, created)
    try:
        _hydrate(sess, remember)
        matches = True
        if scope == "source":
            matches = bool(source_digest and sess.config_digest == _source_identity(vendor, source_digest, evidence_id, filename))
        elif scope == "workspace":
            matches = sess.config_digest == f"workspace:{workspace_mode}"
        return _respond(request, sess, created, {
            **_status(sess, remember),
            "history": sess.chat_history if matches else [],
            "vendor_mismatch": _mismatch_message(sess) if matches else None,
        })
    finally:
        sess.lock.release()


@router.post("/api/chat/credentials")
async def chat_save_key(request: Request, data: ChatPayload):
    from fwmigrate.web_support import chat_credentials, chat_providers

    denied = _guard(request)
    if denied is not None:
        return denied
    payload = data.model_dump()
    sess, created, remember = _context(request)
    if not sess.lock.acquire(blocking=False):
        return _busy(request, sess, created)
    try:
        _hydrate(sess, remember)
        try:
            api_key = chat_providers.validate_api_key(payload.get("api_key"))
        except ValueError as exc:
            return _respond(request, sess, created, {"ok": False, "error": str(exc)}, 400)
        try:
            models = chat_providers.fetch_models(api_key=api_key)
        except Exception as exc:
            return _respond(request, sess, created, {"ok": False, "error": chat_providers.provider_error(exc)}, 400)
        preferred = payload.get("model") or sess.google_model
        model = chat_providers.pick_default_model(models, preferred if isinstance(preferred, str) else None)
        if remember:
            chat_credentials.save_google_ai(api_key=api_key, model=model)
            sess.google_saved_stamp = _saved_stamp(chat_credentials.load())
        sess.google_api_key, sess.google_model, sess.google_models = api_key, model, models
        sess.chat_history, sess.config_summary, sess.config_digest = [], None, None
        sess.working_context.clear()
        sess.context_cache.clear()
        return _respond(request, sess, created, {"ok": True, "message": "API key verified and models loaded.", **_status(sess, remember)})
    finally:
        sess.lock.release()


@router.delete("/api/chat/credentials")
async def chat_remove_key(request: Request):
    from fwmigrate.web_support import chat_credentials, chat_providers

    denied = _guard(request)
    if denied is not None:
        return denied
    sess, created, remember = _context(request)
    if not sess.lock.acquire(blocking=False):
        return _busy(request, sess, created)
    try:
        _hydrate(sess, remember)
        if remember:
            chat_credentials.remove_google_ai()
            sess.google_saved_stamp = _saved_stamp(chat_credentials.load())
        sess.google_api_key = None
        sess.google_models = list(chat_providers.FALLBACK_MODELS)
        _clear_context(sess)
        return _respond(request, sess, created, {"ok": True, **_status(sess, remember)})
    finally:
        sess.lock.release()


@router.post("/api/chat/model")
async def chat_set_model(request: Request, data: ChatPayload):
    from fwmigrate.web_support import chat_credentials, chat_providers

    denied = _guard(request)
    if denied is not None:
        return denied
    sess, created, remember = _context(request)
    if not sess.lock.acquire(blocking=False):
        return _busy(request, sess, created)
    try:
        _hydrate(sess, remember)
        try:
            model = chat_providers.validate_model(data.model_dump().get("model"))
        except ValueError as exc:
            return _respond(request, sess, created, {"ok": False, "error": str(exc)}, 400)
        sess.google_model = model
        if remember and sess.google_api_key:
            chat_credentials.save_model(model)
            sess.google_saved_stamp = _saved_stamp(chat_credentials.load())
        return _respond(request, sess, created, {"ok": True, **_status(sess, remember)})
    finally:
        sess.lock.release()


@router.post("/api/chat")
async def chat_ask(request: Request, data: ChatPayload):
    from fwmigrate.web_support import chat_providers, chat_service
    from fwmigrate.web_support.chat_context import context_route, report_context_budget, report_history, retain_user_context

    denied = _guard(request)
    if denied is not None:
        return denied
    payload = data.model_dump()
    question = str(payload.get("question") or "").strip()
    if not question or len(question) > 16000:
        return error_json(400, "Question is empty or too long.")
    vendor = str(payload.get("vendor") or "").strip() or "firewall"
    filename = str(payload.get("filename") or "").strip() or "config"
    preview = payload.get("preview") if isinstance(payload.get("preview"), dict) else None
    source_text = payload.get("source_text") if isinstance(payload.get("source_text"), str) else None
    sess, created, remember = _context(request)
    if not sess.lock.acquire(blocking=False):
        return _busy(request, sess, created)
    try:
        _hydrate(sess, remember)
        if not sess.google_api_key:
            return _respond(request, sess, created, {"ok": False, "error": "Enter your Google AI API key in AI Settings."}, 400)
        model = sess.google_model or chat_providers.DEFAULT_MODEL
        if payload.get("model"):
            try:
                model = chat_providers.validate_model(payload["model"])
            except ValueError as exc:
                return _respond(request, sess, created, {"ok": False, "error": str(exc)}, 400)
        started = perf_counter()
        mode = str(payload.get("workspace_mode") or "report")
        context_hit = False
        if mode != "report":
            from fwmigrate.web_support.workspace_chat import MODE_GUIDANCE, workspace_summary

            if mode not in MODE_GUIDANCE:
                return _respond(request, sess, created, {"ok": False, "error": "Unsupported workspace mode."}, 400)
            digest = f"workspace:{mode}"
            if sess.config_digest != digest:
                sess.chat_history, sess.working_context, sess.context_cache = [], [], {}
            sess.config_digest = digest
            sess.config_summary = workspace_summary(mode, payload.get("workspace_snapshot") or {})
            sess.vendor, sess.filename, sess.vendor_mismatch, route = vendor, filename, None, "workspace"
        else:
            route = context_route(question, bool(sess.working_context or report_history(sess.chat_history)))
            digest = sha256(json.dumps([vendor, filename, bool(preview)]).encode()).hexdigest()
            if sess.config_digest != digest:
                sess.chat_history = []
                sess.working_context.clear()
                sess.context_cache.clear()
            sess.config_digest = digest
            sess.config_summary = "" if route == "general" else chat_service.build_config_summary(
                vendor=vendor, filename=filename, preview=preview or {},
                question=chat_service.retrieval_question(question, report_history(sess.chat_history), sess.working_context),
                max_chars=report_context_budget(question, route, 20000, bool(sess.working_context or report_history(sess.chat_history))),
            )
            detected = chat_service.detect_vendor_from_content(source_text or "")
            sess.vendor, sess.filename = vendor, filename
            sess.vendor_mismatch = detected if detected and detected != vendor else None
        diagnostics: dict[str, Any] = {}
        ok, reply = chat_service.ask_ai(
            api_key=sess.google_api_key, model=model, question=question, config_summary=sess.config_summary or "",
            vendor=vendor, filename=filename,
            chat_history=sess.chat_history if route == "workspace" else report_history(sess.chat_history),
            vendor_mismatch=sess.vendor_mismatch, workspace_mode=mode, diagnostics=diagnostics,
            working_context=sess.working_context, context_route=route,
        )
        elapsed_ms = int((perf_counter() - started) * 1000)
        if ok:
            sq, sr = question.replace(sess.google_api_key, "[REDACTED]"), reply.replace(sess.google_api_key, "[REDACTED]")
            sess.working_context = retain_user_context(sess.working_context, sq)
            sess.chat_history = (sess.chat_history + [{"role": "user", "content": sq}, {"role": "assistant", "content": sr}])[-20:]
        return _respond(request, sess, created, {
            "ok": ok, "reply": reply if ok else None, "error": None if ok else reply,
            "history": sess.chat_history, "vendor_mismatch": _mismatch_message(sess),
            "diagnostics": {**diagnostics, "latency_ms": elapsed_ms, "context_route": route, "context_chars": len(sess.config_summary or ""), "context_cache_hit": context_hit},
            **_status(sess, remember),
        })
    finally:
        sess.lock.release()


@router.delete("/api/chat")
async def chat_clear(request: Request):
    denied = _guard(request)
    if denied is not None:
        return denied
    sess, created, remember = _context(request)
    if not sess.lock.acquire(blocking=False):
        return _busy(request, sess, created)
    try:
        _hydrate(sess, remember)
        _clear_context(sess)
        return _respond(request, sess, created, {"ok": True, "history": [], **_status(sess, remember)})
    finally:
        sess.lock.release()
