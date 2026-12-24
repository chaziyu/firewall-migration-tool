from types import SimpleNamespace

import pytest

from fwmigrate.application.errors import ValidationError
from fwmigrate.application.tsf.investigation import investigate_incident
from fwmigrate.tsf import scan_sources


def make_index(root, files):
    entries = {}
    for name, text in files.items():
        path = root / name
        path.write_text(text, encoding="utf-8")
        entries[name] = SimpleNamespace(name=name, rel_path=name, abs_path=path, is_text=True)
    return SimpleNamespace(session_id="one", session_root=root, file_index=entries)


def test_merge_preserves_duplicates_clock_uncertainty_and_references(tmp_path):
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}Description"
    def row(stamp, text):
        return f"{stamp:20}{'high':9}{'general':26}{text}"
    idx = make_index(tmp_path, {
        "show_log_system.txt": "\n".join([header, row("2026/12/04 12:00:00", "failure"),
                                           row("2026/12/04 12:00:00", "failure")]),
        "authd.log": "2026-12-04 12:00:00 error password=synthetic\nunknown event\n",
        "show_log_config.txt": "unrecognized format\n",
    })
    result = investigate_incident(idx, start="2026-12-04T11:55", end="2026-12-04T12:05")
    assert [r["Line"] for r in result["events"]] == [2, 3]
    assert result["groups"][0]["count"] == 2
    assert len(result["groups"][0]["references"]) == 2
    assert len(result["uncertain"]) == 2
    assert next(item for item in result["coverage"] if item["file"] == "show_log_config.txt")["status"] == "Unsupported"
    assert "synthetic" not in str(result)
    assert all(r["File"] in idx.file_index for r in result["events"] + result["uncertain"])
    assert result["coverage"] == investigate_incident(idx, start="2026-12-04T11:55", end="2026-12-04T12:05")["coverage"]


def test_partial_cancelled_and_invalid_sources(tmp_path, monkeypatch):
    idx = make_index(tmp_path, {"authd.log": "error\n" * 10})
    monkeypatch.setattr(scan_sources, "SOURCE_ROWS", 2)
    result = investigate_incident(idx, categories=["GlobalProtect"])
    assert result["coverage"][0]["status"] == "Partial"
    assert result["uncertain_count"] == 2
    assert result["continuation"]
    following = investigate_incident(idx, categories=["GlobalProtect"], continuation=result["continuation"])
    assert following["uncertain"][0]["Line"] == 3
    with pytest.raises(ValidationError):
        investigate_incident(idx, categories=["GlobalProtect"], continuation=result["continuation"] + "x")
    idx.cancelled = True
    assert investigate_incident(idx)["coverage"][0]["status"] == "Cancelled"
    with pytest.raises(ValidationError):
        investigate_incident(idx, categories=["unknown"])
    with pytest.raises(ValidationError):
        investigate_incident(idx, start="2026-12-04T12:05", end="2026-12-04T11:55")


def test_fair_sources_keep_process_clocks_and_unknowns_separate(tmp_path):
    idx = make_index(tmp_path, {
        "authd.log": "2026-12-04 12:00:00.123 +0000 authenticated\nplain line\n" * 4,
        "ha_agent.log": "2026-12-03 12:00:00.123 +0200 state\n" * 4,
        "routed.log": "2026-12-02 12:00:00.123 -0800 route\n" * 4,
        "configd.log": "2026-12-01 12:00:00.123 +0000 config\n" * 4,
    })
    result = investigate_incident(idx)
    assert {r["File"] for r in result["events"]} == set(idx.file_index)
    assert {r["Clock offset"] for r in result["events"]} == {"+00:00", "+02:00", "-08:00"}
    assert len(result["uncertain"]) == 4
    assert all(r["Clock"] == "Process local" for r in result["events"])
