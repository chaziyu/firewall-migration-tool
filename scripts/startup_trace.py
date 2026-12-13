"""Opt-in, payload-free startup milestones for a single desktop run."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path

_PROCESS_START_NS = time.perf_counter_ns()
_WRITE_LOCK = threading.Lock()
_RUN_ID_RE = re.compile(r"^startup-[0-9a-f]{32}$")
_ALLOWED_EVENTS = frozenset(
    {
        "python_entry",
        "http_bound",
        "frontend_index_available",
        "flask_factory_started",
        "flask_factory_complete",
        "flask_factory_failed",
    }
)


def record_startup_event(event: str) -> None:
    """Append a timing-only event when the benchmark explicitly enables tracing."""
    trace_dir = os.environ.get("FWMIGRATE_STARTUP_TRACE_DIR")
    if not trace_dir or event not in _ALLOWED_EVENTS:
        return
    try:
        directory = Path(trace_dir)
        directory.mkdir(parents=True, exist_ok=True)
        run_id = os.environ.get("FWMIGRATE_STARTUP_RUN_ID", "")
        if not _RUN_ID_RE.fullmatch(run_id):
            run_id = ""
        now_ns = time.perf_counter_ns()
        record = {
            "process": "backend",
            "pid": os.getpid(),
            "run_id": run_id,
            "event": event,
            "elapsed_ms": (now_ns - _PROCESS_START_NS) / 1_000_000,
            "perf_counter_ns": now_ns,
        }
        path = directory / f"backend-{os.getpid()}.jsonl"
        with _WRITE_LOCK, path.open("a", encoding="utf-8", newline="\n") as trace_file:
            trace_file.write(json.dumps(record, separators=(",", ":")) + "\n")
    except OSError:
        # Tracing is optional and must never stop application startup.
        return
