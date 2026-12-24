from types import SimpleNamespace
import tracemalloc
import threading

import pytest

from fwmigrate.application.errors import ValidationError
from fwmigrate.application.tsf.search import search_tsf_events
from fwmigrate.application.tsf.logs import TsfLogService
from fwmigrate.tsf import smart_search


def index(tmp_path, name, content, session="one"):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    entry = SimpleNamespace(name=name, rel_path=name, abs_path=path)
    return SimpleNamespace(session_id=session, session_root=tmp_path, file_index={name: entry})


def test_wrapped_record_and_structured_filters(tmp_path):
    name = "show_log_globalprotect.txt"
    header = f"{'Time':20}{'Portal/Gateway':32}{'Status':16}{'Event':36}{'Region':10}{'Source':7}User"
    data = "\n".join([header, "Host Name    Client", "2026/12/04 12:00:00  portal",
                       " " * 20 + "gateway continuation password=synthetic", "tail",
                       "2026/12/04 12:01:00  next"])
    idx = index(tmp_path, name, data)
    result = search_tsf_events(idx, path_filter="", query="continuation", from_ts="2026-12-04T12:00")
    assert [(r["Line"], r["EndLine"], r["Timestamp"]) for r in result["events"]] == [(3, 5, "2026-12-04 12:00:00")]
    assert "synthetic" not in str(result)
    assert len(search_tsf_events(idx, path_filter="", to_ts="2026-12-04T12:00")["events"]) == 1


def test_large_results_continue_and_are_session_bound(tmp_path):
    idx = index(tmp_path, "large.log", ("2026-12-04 12:00:00 error\n" * 1105))
    first = search_tsf_events(idx, path_filter="", query="error")
    second = search_tsf_events(idx, path_filter="", query="error", cursor=first["continuation"])
    assert len(first["events"]) == 1000 and len(second["events"]) == 105
    assert second["events"][0]["Line"] == 1001
    assert not second["continuation"]
    idx.session_id = "two"
    with pytest.raises(ValidationError):
        search_tsf_events(idx, path_filter="", query="error", cursor=first["continuation"])
    idx.session_id = "one"
    with pytest.raises(ValidationError):
        search_tsf_events(idx, path_filter="", query="other", cursor=first["continuation"])


def test_large_unordered_log_checkpoints_and_cancellation(tmp_path, monkeypatch):
    name = "show_log_system.txt"
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}Description"
    def row(stamp):
        return f"{stamp:20}{'high':9}{'general':26}" + "x" * 18000
    content = header + "\n" + "\n".join(row(s) for s in (
        ["2026/12/04 12:00:00", "2026/12/02 12:00:00"] * 1000
    ))
    idx = index(tmp_path, name, content)
    assert len(content) > 32 * 1024 * 1024
    monkeypatch.setattr(smart_search, "MAX_RESULTS", 5000)
    tracemalloc.start()
    first = search_tsf_events(idx, path_filter="", query="absent")
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert first["stats"]["events_examined"] == 2000
    assert peak < 24 * 1024 * 1024
    second = search_tsf_events(idx, path_filter="", from_ts="2026-12-05T00:00")
    assert second["stats"]["checkpoint_bytes"] > 32 * 1024 * 1024
    matching = search_tsf_events(idx, path_filter="", from_ts="2026-12-03T00:00", query="xxx")
    assert len(matching["events"]) == 1000
    idx.cancelled = True
    assert search_tsf_events(idx, path_filter="", query="x")["stats"]["stop_reason"] == "cancelled"


def test_byte_continuation_preserves_records(tmp_path, monkeypatch):
    idx = index(tmp_path, "generic.log", "".join(f"2026-12-04 12:00:00 error {n}\n" for n in range(30)))
    monkeypatch.setattr(smart_search, "MAX_BYTES", 200)
    cursor = None
    lines = []
    for _ in range(20):
        result = search_tsf_events(idx, path_filter="", query="error", cursor=cursor)
        lines.extend(row["Line"] for row in result["events"])
        cursor = result["continuation"]
        if not cursor:
            break
    assert lines == list(range(1, 31))


def test_archive_analyzer_continues_with_its_own_limit(tmp_path, monkeypatch):
    from fwmigrate.tsf import diagnostic_scan

    idx = index(tmp_path, "show_log_system.txt", f"{'Time':20}{'Severity':9}{'Subtype':26}Description\n" +
                "\n".join(f"{'2026/12/04 12:00:00':20}{'high':9}{'general':26}event {n}" for n in range(6)))
    sessions = SimpleNamespace(lock=threading.Lock(), require_index=lambda _sid: idx)
    service = TsfLogService(sessions)
    monkeypatch.setattr(diagnostic_scan, "MAX_RETAINED_ROWS", 2)
    first = service.analyze_session_file("one", "show_log_system.txt")
    assert first["coverage"]["reasons"] == ["row_limit"]
    second = service.analyze_session_file("one", "show_log_system.txt", cursor=first["coverage"]["continuation"])
    assert [r["Line"] for r in second["timeline_preview"]] == [4, 5]
    with pytest.raises(ValidationError):
        service.analyze_session_file("one", "show_log_system.txt", start="2026-12-04T10:00",
                                     cursor=first["coverage"]["continuation"])
