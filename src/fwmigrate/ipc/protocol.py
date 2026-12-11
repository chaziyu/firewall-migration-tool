"""Bounded JSON-Lines RPC dispatcher used by the native desktop launcher."""

from __future__ import annotations

import json
from typing import Any, Callable

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 16 * 1024 * 1024


class RpcError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class DeferredResponse:
    """A handler result that will produce its response after background work."""

    def __init__(self, start: Callable[[Callable[..., None]], None]) -> None:
        self.start = start


class JsonLineDispatcher:
    def __init__(self) -> None:
        self._methods: dict[str, Callable[[dict[str, Any]], Any]] = {}

    def register(self, method: str, handler: Callable[[dict[str, Any]], Any]) -> None:
        if not method or method in self._methods:
            raise ValueError("IPC method names must be unique and non-empty.")
        self._methods[method] = handler

    def dispatch(self, raw: bytes) -> bytes:
        return self._dispatch(raw, None) or b""

    def dispatch_async(self, raw: bytes, write_response: Callable[[bytes], None]) -> bytes | None:
        return self._dispatch(raw, write_response)

    def _dispatch(self, raw: bytes, write_response: Callable[[bytes], None] | None) -> bytes | None:
        request_id: str | int | None = None
        method = ""
        try:
            if len(raw) > MAX_MESSAGE_BYTES:
                raise RpcError("message_too_large", "IPC message exceeds the size limit.")
            message = json.loads(raw)
            if not isinstance(message, dict):
                raise RpcError("invalid_request", "IPC request must be a JSON object.")
            request_id = message.get("id")
            method = message.get("method") if isinstance(message.get("method"), str) else ""
            if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
                raise RpcError("invalid_request", "IPC request id is invalid.")
            if message.get("version") != PROTOCOL_VERSION:
                raise RpcError("unsupported_version", "IPC protocol version is not supported.")
            if not method or len(method) > 128:
                raise RpcError("invalid_request", "IPC method is invalid.")
            params = message.get("params", {})
            if not isinstance(params, dict):
                raise RpcError("invalid_request", "IPC params must be a JSON object.")
            handler = self._methods.get(method)
            if handler is None:
                raise RpcError("method_not_found", "IPC method is not available.")
            result = handler(params)
            if isinstance(result, DeferredResponse):
                if write_response is None:
                    return self._response(request_id, error={
                        "code": "async_dispatch_required",
                        "message": "This IPC operation requires asynchronous dispatch.",
                    })
                result.start(lambda **outcome: write_response(self._response(request_id, **outcome)))
                return None
            return self._response(request_id, result=result)
        except RpcError as exc:
            return self._response(request_id, error={"code": exc.code, "message": str(exc)})
        except (json.JSONDecodeError, UnicodeDecodeError):
            return self._response(request_id, error={"code": "invalid_json", "message": "IPC message is not valid JSON."})
        except Exception:
            return self._response(request_id, error={"code": "internal_error", "message": "IPC operation failed."})

    @staticmethod
    def _response(request_id, *, result=None, error=None) -> bytes:
        response = {"version": PROTOCOL_VERSION, "id": request_id, "ok": error is None}
        response["result" if error is None else "error"] = result if error is None else error
        try:
            payload = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError):
            payload = json.dumps({"version": PROTOCOL_VERSION, "id": request_id, "ok": False,
                                  "error": {"code": "internal_error", "message": "IPC operation failed."}},
                                 separators=(",", ":")).encode("utf-8")
        if len(payload) > MAX_MESSAGE_BYTES:
            payload = json.dumps({"version": PROTOCOL_VERSION, "id": request_id, "ok": False,
                                  "error": {"code": "response_too_large", "message": "IPC response exceeds the size limit."}},
                                 separators=(",", ":")).encode("utf-8")
        return payload + b"\n"
