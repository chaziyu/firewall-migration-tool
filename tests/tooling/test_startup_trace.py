import json

from scripts import startup_trace


def test_startup_trace_is_opt_in_and_contains_timing_only(monkeypatch, tmp_path):
    monkeypatch.delenv("FWMIGRATE_STARTUP_TRACE_DIR", raising=False)
    startup_trace.record_startup_event("python_entry")
    assert not list(tmp_path.iterdir())

    monkeypatch.setenv("FWMIGRATE_STARTUP_TRACE_DIR", str(tmp_path))
    monkeypatch.setenv("FWMIGRATE_STARTUP_RUN_ID", "startup-0123456789abcdef0123456789abcdef")
    startup_trace.record_startup_event("python_entry")
    startup_trace.record_startup_event("untrusted_event")

    [trace_file] = list(tmp_path.glob("backend-*.jsonl"))
    [record] = [json.loads(line) for line in trace_file.read_text(encoding="utf-8").splitlines()]
    assert record["event"] == "python_entry"
    assert record["run_id"] == "startup-0123456789abcdef0123456789abcdef"
    assert record["elapsed_ms"] >= 0
    assert set(record) == {"process", "pid", "run_id", "event", "elapsed_ms", "perf_counter_ns"}
    assert record["perf_counter_ns"] > 0


def test_startup_trace_rejects_invalid_run_id(monkeypatch, tmp_path):
    monkeypatch.setenv("FWMIGRATE_STARTUP_TRACE_DIR", str(tmp_path))
    monkeypatch.setenv("FWMIGRATE_STARTUP_RUN_ID", "contains secrets / query")
    startup_trace.record_startup_event("python_entry")
    [trace_file] = list(tmp_path.glob("backend-*.jsonl"))
    [record] = [json.loads(line) for line in trace_file.read_text(encoding="utf-8").splitlines()]
    assert record["run_id"] == ""
