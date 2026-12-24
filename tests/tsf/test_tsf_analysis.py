import io
from pathlib import Path
from types import SimpleNamespace

from fwmigrate.tsf.connection_view import conversations
from fwmigrate.tsf.diagnostic_findings import findings
from fwmigrate.tsf.extractor import cleanup_session, validate_and_extract
from fwmigrate.tsf.health import analyze as analyze_health
from fwmigrate.application.tsf.health import evaluate_tsf_health
from fwmigrate.application.tsf.search import search_tsf_events
from fwmigrate.tsf.diagnostic_scan import local_window, scan_diagnostic
from fwmigrate.tsf.health_exports import excel_report, pdf_report, word_report
from fwmigrate.tsf.indexer import build_file_index, drop_index
from fwmigrate.tsf.log_bundle import bundle
from fwmigrate.tsf.log_groups import summarize, trace_groups
from fwmigrate.tsf.log_review_summary import capture_summary, review_checks, tunnel_summary
from fwmigrate.tsf.readable_logs import redact, scan, vpn_sessions
from fwmigrate.tsf.smart_search import search as smart_search
from fwmigrate.tsf.vpn_stages import stages


from tests.support.analysis import SAMPLE_TSF_LOG as SAMPLE_LOG
from tests.support.analysis import SAMPLE_TSF_TECHSUPPORT as SAMPLE_TECHSUPPORT
from tests.support.analysis import make_zip_bytes as _make_zip


def test_tsf_smart_search_and_health_and_exports(tmp_path: Path):
    zip_bytes = _make_zip({
        "techsupport.txt": SAMPLE_TECHSUPPORT.encode("utf-8"),
        "var/log/pan/mp-log.log": SAMPLE_LOG.encode("utf-8"),
    })
    res = validate_and_extract(zip_bytes, sessions_root=tmp_path)
    assert res.success and res.session_path is not None

    state = build_file_index(res.session_id, res.session_path)

    hits, stats = smart_search(state, "proposal, synchronized", mode="Any keyword", context=1)
    assert len(hits) >= 2
    assert stats["files"] >= 1

    rows, scanned, skipped = analyze_health(state)
    assert scanned == 1
    assert skipped == 0
    by_metric = {r["Metric"]: r for r in rows}
    assert by_metric["Model"]["Value"] == "PA-820"
    assert by_metric["PAN-OS version"]["Value"] == "11.1.4-h1"
    lifecycle_result = evaluate_tsf_health(state)["lifecycle"]
    assert lifecycle_result is not None
    lifecycle_rows = {row["label"]: row["value"] for row in lifecycle_result["rows"]}
    assert lifecycle_rows["Hardware Model"] == "PA-820"
    assert lifecycle_rows["Firmware Compatibility"] == "Compatible"
    assert by_metric["Disk /"]["Status"] == "Warning"
    assert by_metric["DP CPU / flow_lookup"]["Status"] == "Critical"
    assert by_metric["Process / pan_dhcpd"]["Status"] == "Warning"

    xlsx = excel_report(rows, scanned, skipped, "Acme")
    docx = word_report(rows, scanned, skipped, "Acme")
    pdf = pdf_report(rows, scanned, skipped, "Acme")
    assert xlsx[:2] == b"PK"
    assert docx[:2] == b"PK"
    assert pdf[:4] == b"%PDF"

    drop_index(res.session_id)
    cleanup_session(res.session_id, sessions_root=tmp_path)


def test_tsf_readable_logs_bundle_findings_stages_and_connections():
    assert "supersecret" not in redact("password=supersecret Authorization: Bearer abcdef")

    rows, limited = scan(io.BytesIO(SAMPLE_LOG.encode("utf-8")), "diag.log")
    assert limited is False
    assert len(rows) == 8
    assert all("supersecret" not in r["Text"] for r in rows)

    sessions = vpn_sessions(rows)
    assert len(sessions) == 1
    assert sessions[0]["Seconds"] == 300.0

    obs = findings(rows)
    assert any(o["Observation"] == "Proposal mismatch reported" for o in obs)
    assert any(o["Observation"] == "Portal status connected" for o in obs)

    grouped = summarize(rows)
    assert any(g["Occurrences"] >= 1 for g in grouped)
    traces = trace_groups(rows)
    assert len(traces) == 1 and traces[0]["Trace"] == "t-99"

    stage_rows = stages(rows)
    assert any(s["Stage"] == "Portal" for s in stage_rows)
    assert tunnel_summary(rows)
    assert review_checks(rows)
    assert isinstance(capture_summary(rows), list)

    convs = conversations(rows)
    assert len(convs) == 1
    assert convs[0]["State"] == "Handshake flags observed"

    zip_bytes = _make_zip({"logs/diag.log": SAMPLE_LOG.encode("utf-8"), "bin/raw.exe": b"MZ"})
    b_rows, b_limited = bundle(io.BytesIO(zip_bytes), "bundle.zip")
    assert b_limited is False
    assert len(b_rows) == 8


def test_cli_window_before_retention_and_coverage():
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}Description"
    lines = [
        header,
        f"{'2026/12/04 11:59:59':20}{'info':9}{'general':26}before",
        f"{'2026/12/04 12:00:00':20}{'high':9}{'general':26}state changed",
        f"{'2026/12/04 12:00:01':20}{'critical':9}{'general':26}state changed",
        "2026/99/04 12:00:02  malformed",
    ]
    data = "\n".join(lines).encode()
    rows, coverage = scan_diagnostic(
        io.BytesIO(data), "show_log_system.txt",
        start="2026-12-04T12:00:00", end="2026-12-04T12:00:01", max_rows=2,
    )
    assert [r["Level"] for r in rows] == ["high", "critical"]
    assert coverage["outside_window"] == 1
    assert coverage["unknown_excluded"] == 1
    assert coverage["unknown_timestamps"] == 1
    assert coverage["malformed_rows"] == 1
    assert coverage["reasons"] == ["malformed_rows"]
    assert coverage["first_timestamp"] == "2026-12-04 11:59:59"
    assert coverage["last_timestamp"] == "2026-12-04 12:00:01"
    rows, coverage = scan_diagnostic(io.BytesIO(data), "show_log_system.txt", max_rows=1)
    assert len(rows) == 1 and "row_limit" in coverage["reasons"]
    rows, coverage = scan_diagnostic(io.BytesIO(data), "show_log_system.txt", start="2027-01-01T00:00")
    assert rows == [] and coverage["unknown_excluded"] == 1


def test_scan_limits_generic_fallback_and_time_validation():
    import pytest

    rows, coverage = scan_diagnostic(io.BytesIO(b"plain log\nnext line\n"), "generic.log")
    assert len(rows) == 2 and coverage["parser"] == "generic"
    assert coverage["unknown_timestamps"] == 2 and coverage["complete"]
    rows, coverage = scan_diagnostic(io.BytesIO(b"plain log\nnext line\n"), "generic.log", max_bytes=10)
    assert len(rows) == 1 and coverage["reasons"] == ["byte_limit"]
    _, coverage = scan_diagnostic(io.BytesIO(b"abc\x00def\n"), "generic.log")
    assert coverage["reasons"] == ["binary"]
    _, coverage = scan_diagnostic(io.BytesIO(b"one\ntwo\n"), "generic.log", max_lines=1)
    assert coverage["reasons"] == ["line_limit"]
    _, coverage = scan_diagnostic(io.BytesIO(b"x" * 65537), "generic.log")
    assert coverage["reasons"] == ["line_length"]
    _, coverage = scan_diagnostic(io.BytesIO(b"unexpected header\n"), "show_log_system.txt")
    assert coverage["parser"] == "unsupported_header"
    assert "unsupported_header" in coverage["reasons"]
    _, coverage = scan_diagnostic(io.BytesIO(b""), "show_log_system.txt")
    assert coverage["reasons"] == ["unsupported_header"]
    with pytest.raises(ValueError):
        local_window("2026-12-05T00:00", "2026-12-04T00:00")
    with pytest.raises(ValueError):
        local_window("2026-12-04T00:00Z")
    with pytest.raises(ValueError):
        local_window("2026-02-30T00:00")


def test_event_search_uses_system_column_and_keeps_keyword_search(tmp_path):
    path = "tmp/cli/logs/show_log_system.txt"
    source = tmp_path / "system.txt"
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}Description"
    source.write_text("\n".join([
        header,
        f"{'2026/12/04 12:00:00':20}{'high':9}{'general':26}state changed",
        f"{'2026/12/04 12:00:01':20}{'info':9}{'general':26}error password=synthetic",
    ]), encoding="utf-8")
    idx = SimpleNamespace(session_root=tmp_path, file_index={
        path: SimpleNamespace(rel_path=path, name="show_log_system.txt", abs_path=source),
    })
    result = search_tsf_events(idx, query="critical,error,warning,failed")
    assert [r["Level hint"] for r in result["events"]] == ["high", "info"]
    assert "synthetic" not in str(result)
    custom = search_tsf_events(idx, query="state changed")
    assert len(custom["events"]) == 1 and custom["events"][0]["Level hint"] == "high"
    generic = tmp_path / "generic.log"
    generic.write_text("2026-12-04 12:00:00 warning example", encoding="utf-8")
    idx.file_index = {"generic.log": SimpleNamespace(rel_path="generic.log", name="generic.log", abs_path=generic)}
    assert search_tsf_events(idx, path_filter="", query="warning")["events"][0]["Level hint"] == "warning"
    idx.file_index = {path: SimpleNamespace(rel_path=path, name="show_log_system.txt", abs_path=generic)}
    assert search_tsf_events(idx, query="warning")["events"][0]["Level hint"] == "unknown"
