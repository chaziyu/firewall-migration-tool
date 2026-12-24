from types import SimpleNamespace

import pytest

from fwmigrate.application.errors import ValidationError
from fwmigrate.application.tsf.search import search_tsf_events
from fwmigrate.tsf import smart_search


def event_index(tmp_path, files):
    index = {}
    for name, content in files.items():
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")
        index[name] = SimpleNamespace(rel_path=name, name=name, abs_path=path)
    return SimpleNamespace(session_root=tmp_path, file_index=index)


def system_line(stamp, level, message):
    return f"{stamp:20}{level:9}{'general':26}{message}"


HEADER = f"{'Time':20}{'Severity':9}{'Subtype':26}Description"
SYSTEM = "show_log_system.txt"


def test_filters_precede_result_limit_and_boundaries_are_inclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(smart_search, "MAX_RESULTS", 2)
    lines = [HEADER]
    lines += [system_line("2026/12/01 09:00:00", "low", "match") for _ in range(10)]
    lines += [system_line("2026/12/01 10:00:00", "high", "match"),
              system_line("2026/12/01 10:00:01", "high", "match"),
              system_line("2026/12/01 10:00:01", "high", "match later")]
    idx = event_index(tmp_path, {SYSTEM: "\n".join(lines)})
    result = search_tsf_events(idx, path_filter="", query="match", levels=["HIGH"],
                               from_ts="2026-12-01T10:00:00", to_ts="2026-12-01 10:00:01")
    assert [row["Line"] for row in result["events"]] == [12, 13]
    assert all(row["Level source"] == "verified" for row in result["events"])
    assert result["stats"]["stop_reason"] == "result_limit"
    assert result["filters"]["levels"] == ["high"]


def test_unknown_times_levels_hints_and_redaction(tmp_path):
    idx = event_index(tmp_path, {
        SYSTEM: "\n".join([HEADER, system_line("2026/12/01 10:00:00", "info", "error password=synthetic")]),
        "generic.log": "match warning token=synthetic\n2026-12-01 10:00:00 match info\n",
        "show_log_config.txt": "match error password=synthetic\n",
    })
    result = search_tsf_events(idx, path_filter="", query="match,error")
    by_file = {row["File"]: row for row in result["events"]}
    assert by_file[SYSTEM]["Level hint"] == "info"
    assert by_file[SYSTEM]["Level source"] == "verified"
    assert by_file["generic.log"]["Level source"] == "hint"
    assert by_file["show_log_config.txt"]["Level source"] == "unknown"
    assert "synthetic" not in str(result["events"])
    bounded = search_tsf_events(idx, path_filter="", query="match,error", from_ts="2026-12-01T10:00")
    assert len(bounded["events"]) == 2
    assert all(row["Timestamp"] for row in bounded["events"])
    assert search_tsf_events(idx, path_filter="", query="match", levels=[])["stats"]["stop_reason"] == "no_levels"


@pytest.mark.parametrize("filters", [
    {"from_ts": "2026-02-30T10:00"}, {"to_ts": "2026-12-01T10:00Z"},
    {"from_ts": "2026-12-02T00:00", "to_ts": "2026-12-01T00:00"},
    {"from_ts": 3}, {"levels": "high"}, {"levels": [False]}, {"levels": ["bad level"]},
])
def test_invalid_filters_rejected(tmp_path, filters):
    idx = event_index(tmp_path, {})
    with pytest.raises(ValidationError):
        search_tsf_events(idx, query="error", **filters)


def test_byte_limit_and_long_lines_are_reported(tmp_path, monkeypatch):
    idx = event_index(tmp_path, {"generic.log": "error first\n" + "x" * 100 + "\nerror last\n"})
    monkeypatch.setattr(smart_search, "MAX_BYTES", 30)
    result = search_tsf_events(idx, path_filter="", query="error")
    assert len(result["events"]) == 1
    assert result["stats"]["stop_reason"] == "byte_limit"
    assert result["stats"]["bytes"] == 30
    monkeypatch.setattr(smart_search, "MAX_BYTES", 1000)
    monkeypatch.setattr(smart_search, "MAX_LINE", 32)
    result = search_tsf_events(idx, path_filter="", query="error")
    assert len(result["events"]) == 2
    assert result["stats"]["long_lines"] == 1
    assert result["stats"]["stop_reason"] == "complete"


def test_default_query_includes_only_explicit_high_or_critical_as_extra(tmp_path):
    idx = event_index(tmp_path, {SYSTEM: "\n".join([
        HEADER, system_line("2026/12/01 10:00:00", "high", "state changed"),
        system_line("2026/12/01 10:00:01", "low", "state changed"),
    ])})
    result = search_tsf_events(idx, query="critical,error,warning,failed")
    assert len(result["events"]) == 1
    assert result["events"][0]["Level hint"] == "high"


def test_misaligned_system_rows_do_not_claim_verified_severity(tmp_path):
    idx = event_index(tmp_path, {SYSTEM: HEADER + "\n2026/12/01 10:00:00xhigh     general                   match"})
    row = search_tsf_events(idx, query="match")["events"][0]
    assert row["Level source"] == "unknown"


def test_event_text_keeps_long_lines_and_masks_before_excerpts(tmp_path):
    idx = event_index(tmp_path, {"generic.log": "error " + "x" * 5000 + ' password="synthetic value"\n'})
    row = search_tsf_events(idx, path_filter="", query="error", levels=["error"])["events"][0]
    assert len(row["Text"]) > 5000
    assert row["Level source"] == "hint"
    assert "synthetic value" not in str(row)
