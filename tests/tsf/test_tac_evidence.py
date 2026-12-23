from types import SimpleNamespace

from fwmigrate.tsf import tac_report
from fwmigrate.tsf.diagnostic_report import diagnostic_sections
from fwmigrate.tsf.readable_logs import normalize


def test_preflight_resumes_with_mask_state_and_source_timestamp(tmp_path, monkeypatch):
    path = tmp_path / "show_log_system.txt"
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}Description\n"
    row = f"{'2026/12/04 12:00:00':20}{'high':9}{'general':26}event\n"
    path.write_text(header + "-----BEGIN PRIVATE KEY-----\n" + ("sensitive material\n" * 20)
                    + "-----END PRIVATE KEY-----\n" + row, encoding="utf-8")
    entry = SimpleNamespace(name=path.name, rel_path=path.name, abs_path=path, is_text=True)
    index = SimpleNamespace(session_root=tmp_path, session_id="one", file_index={path.name: entry})
    monkeypatch.setattr(tac_report, "MAX_FILE_BYTES", 128)
    selected = [{"file": path.name, "line": 12, "end_line": 13},
                {"file": path.name, "line": 24, "time": "forged"}]
    for _ in range(30):
        result = tac_report.preflight_tac_evidence(index, selected)
        if result["complete"]:
            break
    assert result["counts"] == {"verified": 2, "partial": 0, "unavailable": 0, "pending": 0}
    refs = tac_report._references(index, selected)
    tac_report._collect(index, refs)
    assert all("sensitive material" not in str(ref["parts"]) for ref in refs)
    assert refs[1]["time"] == "2026-12-04 12:00:00"


def test_preflight_counts_partial_unavailable_and_unbounded_masks(tmp_path):
    path = tmp_path / "sample.log"
    path.write_text('password="unfinished\nUNBOUNDED\nsensitive material\n', encoding="utf-8")
    entry = SimpleNamespace(name=path.name, rel_path=path.name, abs_path=path, is_text=True)
    index = SimpleNamespace(session_root=tmp_path, file_index={path.name: entry})
    result = tac_report.preflight_tac_evidence(index, [
        {"file": path.name, "line": 2, "end_line": 5}, {"file": path.name, "line": 10},
    ])
    assert result["counts"]["partial"] == 1 and result["counts"]["unavailable"] == 1
    refs = tac_report._references(index, [{"file": path.name, "line": 3}])
    tac_report._collect(index, refs)
    assert refs[0]["parts"][0][1] == "[REDACTED]"


def test_structured_config_exports_operation_without_arguments():
    row = normalize("2026-12-04 12:00:00 event", 2, "show_log_config.txt")
    row.update({"Category": "Config", "CLI Command": "set password sensitive", "CLI Admin": "operator"})
    for kind in ("events", "groups", "timeline"):
        sections = diagnostic_sections([row], kind)
        assert "operator" in str(sections)
        assert "sensitive" not in str(sections)
