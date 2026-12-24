from types import SimpleNamespace

import pytest

from fwmigrate.tsf.log_coverage import check_log_coverage
from fwmigrate.tsf import scan_sources


def test_coverage_resumes_and_keeps_out_of_order_bounds(tmp_path, monkeypatch):
    path = tmp_path / "show_log_system.txt"
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}Description"
    rows = [f"{stamp:20}{'high':9}{'general':26}event" for stamp in
            ("2026/12/04 12:00:00", "2026/11/01 12:00:00", "2026/12/05 12:00:00")]
    path.write_text("\n".join([header, *rows]) + "\n", encoding="utf-8")
    entry = SimpleNamespace(name=path.name, rel_path=path.name, abs_path=path, is_text=True)
    index = SimpleNamespace(session_root=tmp_path, session_id="one", file_index={path.name: entry})
    monkeypatch.setattr(scan_sources, "SOURCE_ROWS", 1)
    # A small byte budget exercises continuation independently of result limits.
    first = check_log_coverage(index)
    assert first["coverage"][0]["first"] == "2026-11-01 12:00:00"
    assert first["coverage"][0]["last"] == "2026-12-05 12:00:00"
    second = check_log_coverage(index)
    assert second["coverage"][0]["first"] == first["coverage"][0]["first"]
    with pytest.raises(ValueError):
        check_log_coverage(index, continuation="invalid")
