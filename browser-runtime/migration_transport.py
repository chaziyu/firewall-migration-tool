"""Browser-only conversion transport helper for the unified /api/conversion API."""

from __future__ import annotations

from sys import getsizeof

MIB = 1024 * 1024
MAX_RETAINED_BYTES = 128 * MIB
MAX_OBJECTS = 2_000_000
PAGE_ROWS = 2048
PAGE_BYTES = 4 * MIB


def route_identity(path: str) -> tuple[str | None, str | None]:
    """Identify unified /api/conversion endpoints for browser transport hooks."""
    normalized = path.rstrip("/")
    if normalized == "/api/conversion/pairs":
        return "all", "pairs"
    if normalized == "/api/conversion":
        return "session", "start"
    prefix = "/api/conversion/"
    if not normalized.startswith(prefix):
        return None, None
    tail = normalized[len(prefix):]
    conv_id, _, action = tail.partition("/")
    if not conv_id:
        return None, None
    if not action:
        return conv_id, "update_or_delete"
    if action in {"result", "export"}:
        return conv_id, action
    return None, None


def within_budget(value, limit: int = MAX_RETAINED_BYTES) -> bool:
    """Bound retained Python object graphs, counting shared objects once."""
    seen = set()
    stack = [iter((value,))]
    total = 0
    sentinel = object()
    while stack:
        item = next(stack[-1], sentinel)
        if item is sentinel:
            stack.pop()
            continue
        ident = id(item)
        if ident in seen:
            continue
        seen.add(ident)
        total += getsizeof(item)
        if total > limit or len(seen) > MAX_OBJECTS:
            return False
        if isinstance(item, dict):
            stack.append(iter(item.values()))
            stack.append(iter(item.keys()))
        elif isinstance(item, (list, tuple)):
            stack.append(iter(item))
    return True


def install(app):
    """Install browser-only reset hook on the private Pyodide Flask instance."""
    from flask import request

    @app.before_request
    def clear_on_reset():
        if request.method == "POST" and request.path == "/api/session/reset":
            engine = app.extensions.get("conversion_engine")
            if engine is not None:
                engine.clear_all()
        return None

    return app.extensions.get("conversion_engine")
