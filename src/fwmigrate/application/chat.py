"""Application operations for the in-memory AI configuration assistant."""

from __future__ import annotations

from hashlib import sha256
from typing import Callable

from fwmigrate.web_support.chat_service import (
    ChatSessionStore,
    ask_gemini,
    build_config_summary,
    chat_store,
    detect_vendor_from_content,
    get_api_key_status,
)


class ChatApplicationError(ValueError):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


class ChatApplicationService:
    """Manage chat context, keys, and requests without Flask session state."""

    def __init__(self, store: ChatSessionStore | None = None,
                 ask_function: Callable = ask_gemini) -> None:
        self._store = store or chat_store
        self._ask = ask_function

    @staticmethod
    def _mismatch_message(session) -> str | None:
        if session.vendor_mismatch and session.vendor and session.vendor_mismatch != session.vendor:
            return f"Note: Selected vendor indicated {session.vendor}, while configuration content looks like {session.vendor_mismatch}."
        return None

    def state(self, session_id: str | None, *, allow_env_fallback: bool = True) -> dict:
        session = self._store.get(session_id)
        if session is None:
            return {
                "history": [], "vendor_mismatch": None,
                "key_status": get_api_key_status(None, allow_env_fallback=allow_env_fallback),
            }
        return {
            "history": session.chat_history,
            "vendor_mismatch": self._mismatch_message(session),
            "key_status": get_api_key_status(session.gemini_api_key, allow_env_fallback=allow_env_fallback),
        }

    def set_key(self, session_id: str | None, api_key, *, allow_env_fallback: bool = True) -> dict:
        session, created = self._store.get_or_create(session_id)
        cleaned = str(api_key or "").strip()
        session.gemini_api_key = cleaned or None
        return {
            "ok": True,
            "key_status": get_api_key_status(session.gemini_api_key, allow_env_fallback=allow_env_fallback),
            "session_id": session.session_id,
            "created": created,
        }

    def ask(self, session_id: str | None, payload: dict, *, allow_env_fallback: bool = True) -> dict:
        question = str(payload.get("question") or "").strip()
        if not question:
            raise ChatApplicationError("Question cannot be empty.")
        vendor = str(payload.get("vendor") or "").strip() or "firewall"
        filename = str(payload.get("filename") or "").strip() or "config"
        preview = payload.get("preview") if isinstance(payload.get("preview"), dict) else None
        source_text = payload.get("source_text") if isinstance(payload.get("source_text"), str) else None
        session, created = self._store.get_or_create(session_id)

        digest_input = f"{vendor}|{filename}|{preview.get('source_digest') if preview else ''}|{len(source_text or '')}"
        digest = sha256(digest_input.encode("utf-8")).hexdigest()
        if session.config_summary is None or session.config_digest != digest or preview is not None:
            if preview is not None or source_text:
                session.config_summary = build_config_summary(
                    vendor=vendor, filename=filename, preview=preview, source_text=source_text,
                )
                session.config_digest = digest
                session.vendor = vendor
                session.filename = filename
                detected = detect_vendor_from_content(source_text or "")
                session.vendor_mismatch = detected if detected and detected != vendor else None

        if not session.config_summary:
            raise ChatApplicationError("No active firewall configuration context provided.", 404)
        ok, reply = self._ask(
            question=question,
            config_summary=session.config_summary,
            vendor=session.vendor or vendor,
            filename=session.filename or filename,
            chat_history=session.chat_history,
            vendor_mismatch=session.vendor_mismatch,
            api_key_override=session.gemini_api_key,
            allow_env_fallback=allow_env_fallback,
        )
        if ok:
            session.chat_history.extend((
                {"role": "user", "content": question},
                {"role": "assistant", "content": reply},
            ))
        return {
            "ok": ok,
            "reply": reply,
            "history": session.chat_history,
            "vendor_mismatch": self._mismatch_message(session),
            "key_status": get_api_key_status(session.gemini_api_key, allow_env_fallback=allow_env_fallback),
            "session_id": session.session_id,
            "created": created,
        }

    def clear(self, session_id: str | None) -> dict:
        session = self._store.get(session_id)
        if session is not None:
            session.chat_history = []
        return {"ok": True}

    def reset(self) -> None:
        self._store.clear_all()
