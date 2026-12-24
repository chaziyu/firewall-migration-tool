import json
from types import SimpleNamespace

from scripts.benchmarks import benchmark_desktop_startup as benchmark


def test_benchmark_summary_reports_p50_and_p95() -> None:
    assert benchmark._summarize([40, 10, 30, 20]) == {"count": 4, "p50": 25.0, "p95": 40}
    assert benchmark._summarize([]) == {"count": 0, "p50": None, "p95": None}


def test_benchmark_trace_reader_retains_raw_events_and_process_ids(tmp_path) -> None:
    trace = tmp_path / "launcher-123.jsonl"
    trace.write_text(
        json.dumps({"pid": 123, "event": "process_start", "elapsed_ms": 0}) + "\n"
        + json.dumps({"pid": 123, "event": "native_window_shown", "elapsed_ms": 250}) + "\n",
        encoding="utf-8",
    )
    events, pids = benchmark._read_trace(tmp_path)
    assert events["process_start"]["elapsed_ms"] == 0
    assert events["native_window_shown"]["elapsed_ms"] == 250
    assert pids == [123]


def test_startup_readiness_does_not_require_a_user_feature_operation() -> None:
    assert benchmark._REQUIRED_EVENTS == {"frontend_shell_interactive", "capabilities_success"}
    assert "first_backend_operation_success" not in benchmark._REQUIRED_EVENTS


def test_qpc_events_align_to_perf_counter_and_process_creation_bounds() -> None:
    event = {"qpc_ticks": 500_000, "qpc_frequency": 1_000_000}
    assert benchmark._event_perf_counter_ns(event) == 500_000_000
    assert benchmark._elapsed_ms(400_000_000, event) == 100.0
    assert benchmark._elapsed_ms(600_000_000, event) == -100.0


def test_benchmark_quits_through_the_native_quit_command() -> None:
    assert benchmark._WM_COMMAND == 0x0111
    assert benchmark._IDM_TRAY_QUIT == 40002


def test_windows_registry_metadata_is_unavailable_on_non_windows(monkeypatch) -> None:
    monkeypatch.setattr(benchmark.os, "name", "posix")

    assert benchmark._machine_model() == "unavailable"
    assert benchmark._webview2_runtime_version() == "unavailable"


def test_process_tree_snapshot_includes_thread_count() -> None:
    class FakeProcess:
        pid = 7

        @staticmethod
        def children(recursive=True):
            return []

        @staticmethod
        def memory_info():
            return SimpleNamespace(rss=100, private=80, vms=90)

        @staticmethod
        def cpu_times():
            return SimpleNamespace(user=0.25, system=0.5)

        @staticmethod
        def num_threads():
            return 4

        @staticmethod
        def io_counters():
            return SimpleNamespace(read_bytes=10, write_bytes=20)

        @staticmethod
        def create_time():
            return 1.0

    details = []
    snapshot = benchmark._tree_snapshot(FakeProcess(), {}, details)
    assert details == [{
        "pid": 7, "role": "launcher", "working_set_bytes": 100, "private_bytes": 80,
        "cpu_seconds": 0.75, "thread_count": 4,
    }]

    assert snapshot == (100, 80, 0.75, 10, 20, 4)


def test_process_roles_do_not_record_command_line_data() -> None:
    child = SimpleNamespace(pid=8, name=lambda: "fwmigrate-server.exe")
    assert benchmark._process_role(child, 7) == "backend"
    child.name = lambda: "msedgewebview2.exe"
    for args, expected in [
        ([], "browser"), (["--type=renderer"], "renderer"),
        (["--type=gpu-process"], "gpu"), (["--type=utility"], "utility"),
        (["--type=unknown"], "other"),
    ]:
        child.cmdline = lambda args=args: ["--private-data=fixture", *args]
        assert benchmark._process_role(child, 7) == expected
