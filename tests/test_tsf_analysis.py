import io
from pathlib import Path
import zipfile

from fwmigrate.tsf.connection_view import conversations
from fwmigrate.tsf.diagnostic_findings import findings
from fwmigrate.tsf.extractor import cleanup_session, validate_and_extract
from fwmigrate.tsf.health import analyze as analyze_health
from fwmigrate.tsf.health_exports import excel_report, pdf_report, word_report
from fwmigrate.tsf.indexer import build_file_index, drop_index
from fwmigrate.tsf.log_bundle import bundle
from fwmigrate.tsf.log_groups import summarize, trace_groups
from fwmigrate.tsf.log_review_summary import capture_summary, review_checks, tunnel_summary
from fwmigrate.tsf.readable_logs import redact, scan, vpn_sessions
from fwmigrate.tsf.smart_search import search as smart_search
from fwmigrate.tsf.vpn_stages import stages


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


SAMPLE_TECHSUPPORT = """
> show system info
hostname: PA-820-HQ
model: PA-820
sw-version: 11.1.4-h1
uptime: 10 days, 2:00:00
device-certificate-status: Valid

> show system disk-space
/dev/root  10G  8.5G  1.5G  85% /

> show system resources
Cpu(s): 20.0 us, 5.0 sy, 0.0 ni, 75.0 id
memory utilization: 82.0%

> show running resource-monitor
CPU load sampling by group:
flow_lookup: 92%

> show high-availability all
Local Information:
State: active
Running Configuration: synchronized

> show high-availability state-synchronization
State Synchronization Status: complete

> show system software status
Process pan_dhcpd stopped
"""

SAMPLE_LOG = "\n".join([
    "date=2026-12-01 time=10:00:00 level=info subtype=vpn vpntunnel=GW1 vpnstate=connected sessionid=s1 srcip=198.51.100.1 dstip=203.0.113.2 msg=\"Tunnel up\" password=supersecret",
    "date=2026-12-01 time=10:05:00 level=info subtype=vpn vpntunnel=GW1 vpnstate=disconnected sessionid=s1 msg=\"Tunnel down\"",
    "2026-12-01 10:06:00 error IKE SA: created 1/1 established 0/1 no proposal chosen",
    "2026-12-01 10:07:00 debug trace_id=t-99 in wan1 -> 192.0.2.1.443 -> 198.51.100.5.51234: tcp syn",
    "2026-12-01 10:07:01 debug 192.0.2.1.443 -> 198.51.100.5.51234: syn",
    "2026-12-01 10:07:02 debug 198.51.100.5.51234 -> 192.0.2.1.443: syn, ack",
    "2026-12-01 10:07:03 debug 192.0.2.1.443 -> 198.51.100.5.51234: ack",
    "Info(12): 12/01/26 10:08:00:123 portal status is connected",
])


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
