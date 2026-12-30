"""Minimal TSF diagnostic workflow regression suite."""

from pathlib import Path
from types import SimpleNamespace
import io
import tracemalloc

from openpyxl import load_workbook
import pytest

from fwmigrate.application.errors import ValidationError
from fwmigrate.application.tsf.configuration import _compare_configs
from fwmigrate.application.tsf.export import export_tsf_health_report
from fwmigrate.application.tsf.health import evaluate_tsf_health
from fwmigrate.application.tsf.investigation import investigate_incident
from fwmigrate.application.tsf.investigation import investigate_log_scenario
from fwmigrate.application.tsf.network import investigate_network
from fwmigrate.application.tsf.overview import evaluate_tsf_overview
from fwmigrate.application.tsf.search import search_tsf_events
from fwmigrate.tsf import scan_sources
from fwmigrate.tsf import smart_search
from fwmigrate.tsf import tac_report
from fwmigrate.tsf.cli_logs import cli_header
from fwmigrate.tsf.cli_logs import parse_cli_log
from fwmigrate.tsf.cli_snapshots import MAX_ROWS
from fwmigrate.tsf.cli_snapshots import SnapshotCollector
from fwmigrate.tsf.extractor import cleanup_session
from fwmigrate.tsf.extractor import validate_and_extract
from fwmigrate.tsf.health import analyze as analyze_health
from fwmigrate.tsf.health_exports import excel_report
from fwmigrate.tsf.health_exports import pdf_report
from fwmigrate.tsf.health_exports import word_report
from fwmigrate.tsf.indexer import build_file_index
from fwmigrate.tsf.indexer import drop_index
from fwmigrate.tsf.log_coverage import check_log_coverage
from fwmigrate.tsf.smart_search import search as keyword_search
from fwmigrate.tsf.source_catalog import build_source_catalog
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.network.interface import PANInterface
from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress
from fwmigrate.vendors.palo_alto.model.routing.bgp import PANBGPConfig
from fwmigrate.vendors.palo_alto.model.routing.logical_router import PANLogicalRouter
from fwmigrate.vendors.palo_alto.model.routing.logical_router import PANVRF
from fwmigrate.vendors.palo_alto.model.routing.static_route import PANStaticRoute
from fwmigrate.vendors.palo_alto.model.routing.virtual_router import PANVirtualRouter
from fwmigrate.vendors.palo_alto.model.vpn.ike import PANIKEGateway
from fwmigrate.vendors.palo_alto.model.vpn.ipsec import PANIPsecTunnel
from tests.support.analysis import make_zip_bytes
from tests.support.analysis import SAMPLE_TSF_LOG as SAMPLE_LOG
from tests.support.analysis import SAMPLE_TSF_TECHSUPPORT as SAMPLE_TECHSUPPORT


def _case_dir(root, name):
    path = root / name
    path.mkdir()
    return path


def parse(kind, lines):
    diagnostics = {}
    rows = list(parse_cli_log(enumerate(lines, 1), f"tmp/cli/logs/show_log_{kind}.txt", diagnostics))
    return rows, diagnostics


def panos_cli_snapshots_table(widths, header, *rows):
    def format_row(values):
        return "".join(str(value).ljust(width) for value, width in zip(values, widths)).rstrip()

    return "\n".join(format_row(values) for values in (header, *rows))


def capture(text):
    collector = SnapshotCollector()
    reader = collector.source("tmp/cli/techsupport.txt")
    for line_no, line in enumerate(text.splitlines(), 1):
        reader.feed(line, line_no)
    return collector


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


def index(tmp_path, name, content, session="one"):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    entry = SimpleNamespace(name=name, rel_path=name, abs_path=path)
    return SimpleNamespace(session_id=session, session_root=tmp_path, file_index={name: entry})


def network_investigation_table(widths, *rows):
    return "\n".join("".join(str(value).ljust(width) for value, width in zip(row, widths)).rstrip()
                     for row in rows)


def state_for(tmp_path, contents):
    path = tmp_path / "techsupport.txt"
    path.write_text(contents, encoding="utf-8")
    entry = SimpleNamespace(name=path.name, rel_path=path.name, abs_path=path)
    return SimpleNamespace(session_root=tmp_path, file_index={entry.rel_path: entry}, cancelled=False)


def make_index(root, files):
    entries = {}
    for name, text in files.items():
        path = root / name
        path.write_text(text, encoding="utf-8")
        entries[name] = SimpleNamespace(name=name, rel_path=name, abs_path=path, is_text=True)
    return SimpleNamespace(session_id="one", session_root=root, file_index=entries)


def scenarios_table(columns, rows):
    def line(values):
        return "".join(f"{value:<{width}}" for value, (_, width) in zip(values, columns)).rstrip()
    return "\n".join([line([name for name, _ in columns]), *(line(row) for row in rows)]) + "\n"


def index_for(root, files):
    entries = {}
    for name, contents in files.items():
        path = root / name
        path.write_text(contents, encoding="utf-8")
        entries[name] = SimpleNamespace(name=name, rel_path=name, abs_path=path, is_text=True)
    return SimpleNamespace(session_id="one", session_root=root, file_index=entries)


HEADER = f"{'Time':20}{'Severity':9}{'Subtype':26}Description"
SYSTEM = "show_log_system.txt"


def _check_system_column_severity_and_redaction():
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}{'Object':33}{'Description'}"
    row = f"{'2026/12/04 12:34:56':20}{'high':9}{'general':26}{'test':33}password=synthetic"
    rows, info = parse("system", [header, "", "=" * 100, row])
    assert info["status"] == "supported"
    assert rows[0]["Timestamp"] == "2026-12-04 12:34:56"
    assert rows[0]["Level"] == "high"
    assert rows[0]["Line"] == rows[0]["EndLine"] == 4
    assert "synthetic" not in str(rows)
    assert rows[0]["File"].endswith("show_log_system.txt")


def _check_config_and_globalprotect_wrapping():
    config = f"{'Time':20}{'Host':16}{'Command':10}{'Admin':11}{'Client':7}Result"
    rows, _ = parse("config", [config, "2026/12/04 12:00:00  host change admin web success"])
    assert rows[0]["Category"] == "Config"
    assert rows[0]["Level"] == "unknown"
    gp = f"{'Time':20}{'Portal/Gateway':32}{'Status':16}{'Event':36}{'Region':10}{'Source':7}User"
    rows, info = parse("globalprotect", [
        gp, "Host Name    Client", "2026/12/04 12:00:00  portal", "", " " * 20 + "gateway continuation",
        "tail", "2026/12/04 12:01:00  next",
    ])
    assert info["malformed_rows"] == 0
    assert len(rows) == 2
    assert (rows[0]["Line"], rows[0]["EndLine"]) == (3, 6)
    assert "gateway continuation" in rows[0]["Text"]
    assert rows[0]["Level"] == "unknown"


def _check_unknown_headers_and_invalid_timestamps():
    rows, info = parse("system", ["2026/12/04 12:00:00 high error"])
    assert rows == [] and info["status"] == "unsupported_header"
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}Description"
    rows, info = parse("system", [header, "2026/99/04 12:00:00  high", "unrecognized layout"])
    assert rows[0]["Timestamp"] == ""
    assert info["malformed_rows"] == 2
    assert cli_header("system", "Time Severity Description") is None


def _check_captured_tables_preserve_scope_and_source_lines():
    hardware = panos_cli_snapshots_table(
        [24, 6, 30, 20], ["name", "id", "speed/duplex/state", "mac address"],
        ["ethernet1/1", "1", "1000/full/up", "00:11:22:33:44:55"],
    )
    logical = panos_cli_snapshots_table(
        [26, 6, 22, 24, 25, 7, 24], ["name", "id", "vsys", "zone", "forwarding", "tag", "address"],
        ["ethernet1/1.10", "2", "vsys1", "trust", "vr:default", "10", "192.0.2.1/24"],
    )
    routes = panos_cli_snapshots_table(
        [44, 40, 7, 11, 6, 19, 12], ["destination", "nexthop", "metric", "flags", "age", "interface", "next-AS"],
        ["192.0.2.0/24", "192.0.2.1", "10", "A S", "", "ethernet1/1", ""],
    )
    ike = panos_cli_snapshots_table(
        [16, 40, 64, 14, 22, 22, 16, 16, 8, 8, 8, 8],
        ["GwID/client IP", "Peer-Address", "Gateway Name", "Role", "Mode", "Algorithm", "Established", "Expiration", "V", "ST", "Xt", "Phase2"],
        ["1", "198.51.100.1", "gateway-a", "initiator", "main", "aes256/sha256", "", "", "1", "Established", "", ""],
    )
    ipsec = panos_cli_snapshots_table(
        [16, 7, 40, 129, 19, 9, 9, 26, 20],
        ["GwID/client IP", "TnID", "Peer-Address", "Tunnel(Gateway)", "Algorithm", "SPI(in)", "SPI(out)", "life(Sec/KB)", "remain-time(Sec)"],
        ["1", "2", "198.51.100.1:4500", "tunnel-a:1(gateway-a)", "aes256/sha256", "", "", "", ""],
    )
    flow = panos_cli_snapshots_table(
        [6, 64, 8, 14, 56, 48, 12, 12],
        ["id", "name", "state", "monitor", "local-ip", "peer-ip", "tunnel-i/f", "mode"],
        ["1", "tunnel-a:1", "active", "off", "192.0.2.1", "198.51.100.1", "tunnel.1", "auto"],
    )
    text = "\n".join([
        "> show interface all", hardware, logical,
        "> show interface management", "Ip address: 192.0.2.2", "Netmask: 255.255.255.0",
        "> show routing route", "VIRTUAL ROUTER: blue (id 1)", routes,
        "> show routing route", "VIRTUAL ROUTER: green (id 2)", routes,
        "> show vpn ike-sa", "IKEv1 phase-1 SAs", ike,
        "> show vpn ipsec-sa", ipsec, "> show vpn flow", flow,
        "> show unrelated", flow,
    ])
    groups = {g["Kind"]: g for g in capture(text).result()}
    assert set(groups) == {"Interfaces", "Management", "Routes", "IKE SAs", "IPsec SAs", "VPN flows"}
    assert [r["Fields"]["Table"] for r in groups["Interfaces"]["Rows"]] == ["Hardware", "Logical"]
    assert groups["Management"]["Rows"][0]["Fields"] == {"Field": "IP address", "Value": "192.0.2.2"}
    route_rows = groups["Routes"]["Rows"]
    assert [r["Fields"]["Virtual router"] for r in route_rows] == ["blue", "green"]
    assert [r["Capture"] for r in route_rows] == [1, 2]
    assert groups["Routes"]["Captures"] == 2
    assert groups["IKE SAs"]["Rows"][0]["Fields"]["Version"] == "IKEv1"
    assert groups["IPsec SAs"]["Rows"][0]["Fields"]["Gateway"] == "gateway-a"
    assert len(groups["VPN flows"]["Rows"]) == 1
    for group in groups.values():
        for row in group["Rows"]:
            assert row["Source"] == "tmp/cli/techsupport.txt"
            assert text.splitlines()[row["Line"] - 1].strip()


def _check_catalog_uses_metadata_and_marks_missing_and_unsupported():
    entries = {
        "a/show_log_globalprotect.txt": SimpleNamespace(rel_path="a/show_log_globalprotect.txt", is_text=True),
        "b/authd.log": SimpleNamespace(rel_path="b/authd.log", is_text=False),
    }
    index = SimpleNamespace(file_index=entries)
    result = evaluate_tsf_overview(index)
    gp = result["catalog"][0]
    assert gp["total"] == 2
    assert [row["status"] for row in gp["files"]] == ["Unscanned", "Unsupported"]
    assert "gpsvc.log" in gp["missing"]
    inspected = build_source_catalog(index, [{"Source": "a/show_log_globalprotect.txt"}])
    assert inspected[0]["files"][0]["status"] == "Inspected"


def _check_selected_fields_compare_scoped_routes_interfaces_vpn_and_duplicates():
    def config(address, route, peer, local_as):
        from fwmigrate.vendors.palo_alto.model.network.config import PANNetworkConfig
        from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
        from fwmigrate.vendors.palo_alto.model.routing.config import PANRoutingConfig
        from fwmigrate.vendors.palo_alto.model.vpn.config import PANVPNConfig
        return PANOSConfig(
            objects=PANObjectConfig(
                addresses=[PANAddress(name="duplicate", source_path="a", ip_netmask=address),
                           PANAddress(name="duplicate", source_path="b", ip_netmask=address)],
            ),
            network=PANNetworkConfig(
                interfaces=[PANInterface(name="ethernet1/1", source_path="i", ipv4_addresses=[address])],
            ),
            routing=PANRoutingConfig(
                virtual_routers=[PANVirtualRouter(name="blue", source_path="vr",
                    static_routes=[PANStaticRoute(name="default", destination=route)],
                    bgp=PANBGPConfig(local_as=local_as))],
                logical_routers=[PANLogicalRouter(name="logical", source_path="lr",
                    vrfs=[PANVRF(name="red", static_routes=[PANStaticRoute(name="default", destination=route)])])],
            ),
            vpn=PANVPNConfig(
                ike_gateways=[PANIKEGateway(name="gw", source_path="gw", peer_address=peer,
                                           raw_extra={"secret": "synthetic-secret"})],
                ipsec_tunnels=[PANIPsecTunnel(name="tunnel", source_path="tun", ike_gateways=["gw"])],
            ),
        )
    result = _compare_configs(config("192.0.2.1/32", "0.0.0.0/0", "198.51.100.1", "64512"),
                              config("192.0.2.2/32", "192.0.2.0/24", "198.51.100.2", "64513"))
    domains = {domain["name"]: domain["rows"] for domain in result["domains"]}
    assert all(name in domains for name in ("Objects & Groups", "Interfaces", "Static Routes", "VPN", "Routing"))
    assert len(domains["Static Routes"]) == 2
    assert all(row["ambiguous_identity"] for row in domains["Objects & Groups"])
    assert "64513" in str(domains["Routing"])
    assert "198.51.100.2" in str(domains["VPN"])
    assert "synthetic-secret" not in str(result)


def _check_filters_precede_result_limit_and_boundaries_are_inclusive(tmp_path, monkeypatch):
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


def _check_large_results_continue_and_are_session_bound(tmp_path):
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


def _check_large_unordered_log_checkpoints_and_cancellation(tmp_path, monkeypatch):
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


def _check_unknown_times_levels_hints_and_redaction(tmp_path):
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


def _check_routes_search_beyond_display_and_keep_router_and_capture(tmp_path):
    widths = [44, 40, 7, 11, 6, 19, 12]
    header = ["destination", "nexthop", "metric", "flags", "age", "interface", "next-AS"]
    default = ["0.0.0.0/0", "192.0.2.1", "10", "A S", "", "ethernet1/1", ""]
    specific = ["192.0.2.0/24", "192.0.2.1", "10", "A S", "", "ethernet1/1", ""]
    ipv6 = ["2001:db8::/32", "2001:db8::1", "10", "A S", "", "ethernet1/1", ""]
    text = "\n".join(["> show routing route", "VIRTUAL ROUTER: blue (id 1)",
                      network_investigation_table(widths, header, *([default] * (MAX_ROWS + 2)), specific),
                      "> show routing route", "VIRTUAL ROUTER: green (id 2)",
                      network_investigation_table(widths, header, specific, ipv6)])
    state = state_for(tmp_path, text)
    result = investigate_network(state, {"kind": "route", "address": "192.0.2.8", "router": "green"})
    assert result["matches"] == 1
    row = result["rows"][0]
    assert row["Fields"]["Virtual router"] == "green" and row["Capture"] == 2
    assert row["Command"] == "show routing route" and row["Prefix length"] == 24
    assert text.splitlines()[row["Line"] - 1].startswith("192.0.2.0/24")
    result = investigate_network(state, {"kind": "route", "address": "192.0.2.8", "router": "blue"})
    assert result["rows"][0]["Prefix length"] == 24
    result = investigate_network(state, {"kind": "route", "address": "2001:db8::5"})
    assert result["matches"] == 1 and result["rows"][0]["Prefix length"] == 32
    for address in ("not-an-ip", "192.0.2.0/24", "fe80::1%eth0"):
        with pytest.raises(ValidationError):
            investigate_network(state, {"kind": "route", "address": address})


def _check_vpn_requires_consistent_explicit_identifiers_and_ha_keeps_unknown_peer(tmp_path):
    widths = [16, 7, 40, 129, 19, 9, 9, 26, 20]
    header = ["GwID/client IP", "TnID", "Peer-Address", "Tunnel(Gateway)", "Algorithm",
              "SPI(in)", "SPI(out)", "life(Sec/KB)", "remain-time(Sec)"]
    rows = [["1", "2", "198.51.100.1", "tunnel-a(gateway-a)", "aes256/sha256"],
            ["1", "2", "198.51.100.2", "tunnel-b(gateway-b)", "aes256/sha256"]]
    text = "\n".join(["> show vpn ipsec-sa", network_investigation_table(widths, header, *rows),
                      "> show high-availability all", "Local Information:", "State: active",
                      "Running Configuration: synchronized", "Peer Information:",
                      "Connection status: down", "Password: synthetic-secret"])
    state = state_for(tmp_path, text)
    vpn = investigate_network(state, {"kind": "vpn", "identifiers": {"Tunnel ID": "2", "Gateway": "gateway-a"}})
    assert vpn["matches"] == 1 and vpn["rows"][0]["Fields"]["Tunnel"] == "tunnel-a"
    ambiguous = investigate_network(state, {"kind": "vpn", "identifiers": {"Tunnel ID": "2"}})
    assert ambiguous["matches"] == 2 and "ambiguous" in ambiguous["note"]
    ha = investigate_network(state, {"kind": "ha"})
    assert [r["Scope"] for r in ha["rows"]] == ["Local Information", "Local Information", "Peer Information"]
    assert "synthetic-secret" not in str(ha)
    state_for(tmp_path, "> show high-availability all\nLocal Information:\nState: active\n")
    assert all(r["Scope"] != "Peer Information" for r in investigate_network(state, {"kind": "ha"})["rows"])


def _check_merge_preserves_duplicates_clock_uncertainty_and_references(tmp_path):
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


def _check_globalprotect_keeps_ambiguous_users_gateways_and_source_ranges(tmp_path):
    cols = [("Time", 20), ("Portal/Gateway", 20), ("Status", 12), ("Event", 20), ("Region", 12),
            ("Source", 10), ("User", 14), ("Gateway", 14), ("Session ID", 14)]
    stamp = "2026/12/04 12:00:00"
    rows = [[stamp, "portal", "failure", "login", "region", "source", user, gateway, sid]
            for user, gateway, sid in [("alice", "gw1", "s1"), ("bob", "gw1", "s1"),
                                       ("alice", "gw2", "s1"), ("alice", "gw1", "s1"),
                                       ("alice", "gw1", "")]]
    text = scenarios_table(cols, rows)
    text += " " * 24 + "password=synthetic\n"
    idx = index_for(tmp_path, {"show_log_globalprotect.txt": text})
    result = investigate_log_scenario(idx, kind="globalprotect")
    assert len(result["observations"]) == 5
    assert len(result["groups"]) == 1
    assert len(result["groups"][0]["references"]) == 2
    assert result["failures"] == [{"event": "login", "count": 5}]
    assert result["failure_gateways"] == [{"gateway": "gw1", "count": 4}, {"gateway": "gw2", "count": 1}]
    assert result["observations"][-1]["EndLine"] > result["observations"][-1]["Line"]
    assert "synthetic" not in str(result)
    filtered = investigate_log_scenario(idx, kind="globalprotect", filters={"user": "bob", "gateway": "gw1"})
    assert len(filtered["observations"]) == 1


def _check_coverage_resumes_and_keeps_out_of_order_bounds(tmp_path, monkeypatch):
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


def _check_tsf_smart_search_and_health_and_exports(tmp_path: Path):
    zip_bytes = make_zip_bytes({
        "techsupport.txt": SAMPLE_TECHSUPPORT.encode("utf-8"),
        "var/log/pan/mp-log.log": SAMPLE_LOG.encode("utf-8"),
    })
    res = validate_and_extract(zip_bytes, sessions_root=tmp_path)
    assert res.success and res.session_path is not None

    state = build_file_index(res.session_id, res.session_path)

    hits, stats = keyword_search(state, "proposal, synchronized", mode="Any keyword", context=1)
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


def _check_health_and_excel_include_snapshot_observations(tmp_path: Path):
    content = "> show interface management\nIp address: 192.0.2.2\n"
    archive = make_zip_bytes({"tmp/cli/techsupport.txt": content.encode()})
    extracted = validate_and_extract(archive, sessions_root=tmp_path)
    assert extracted.success and extracted.session_path is not None
    state = build_file_index(extracted.session_id, extracted.session_path)
    try:
        result = evaluate_tsf_health(state)
        assert result["snapshots"][0]["Rows"][0]["Line"] == 2
        artifact = export_tsf_health_report(state)
        workbook = load_workbook(io.BytesIO(artifact.content))
        findings = list(workbook["Findings"].values)
        assert any(row[0] == "Snapshot / Management" and "192.0.2.2" in row[1] for row in findings)
    finally:
        drop_index(extracted.session_id)
        cleanup_session(extracted.session_id, sessions_root=tmp_path)


def _check_preflight_resumes_with_mask_state_and_source_timestamp(tmp_path, monkeypatch):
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


def _check_preflight_counts_partial_unavailable_and_unbounded_masks(tmp_path):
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


def test_configuration_log_and_cli_parsing():
    _check_system_column_severity_and_redaction()
    _check_config_and_globalprotect_wrapping()
    _check_unknown_headers_and_invalid_timestamps()
    _check_captured_tables_preserve_scope_and_source_lines()
    _check_catalog_uses_metadata_and_marks_missing_and_unsupported()
    _check_selected_fields_compare_scoped_routes_interfaces_vpn_and_duplicates()


def test_search_filtering_and_continuation(tmp_path, monkeypatch):
    with monkeypatch.context() as patch:
        _check_filters_precede_result_limit_and_boundaries_are_inclusive(_case_dir(tmp_path, "case-1"), patch)
    _check_large_results_continue_and_are_session_bound(_case_dir(tmp_path, "case-2"))
    with monkeypatch.context() as patch:
        _check_large_unordered_log_checkpoints_and_cancellation(_case_dir(tmp_path, "case-3"), patch)
    _check_unknown_times_levels_hints_and_redaction(_case_dir(tmp_path, "case-4"))


def test_health_network_and_incident_analysis(tmp_path, monkeypatch):
    _check_tsf_smart_search_and_health_and_exports(_case_dir(tmp_path, "case-10"))
    _check_routes_search_beyond_display_and_keep_router_and_capture(_case_dir(tmp_path, "case-5"))
    _check_vpn_requires_consistent_explicit_identifiers_and_ha_keeps_unknown_peer(_case_dir(tmp_path, "case-6"))
    _check_merge_preserves_duplicates_clock_uncertainty_and_references(_case_dir(tmp_path, "case-7"))
    _check_globalprotect_keeps_ambiguous_users_gateways_and_source_ranges(_case_dir(tmp_path, "case-8"))
    with monkeypatch.context() as patch:
        _check_coverage_resumes_and_keeps_out_of_order_bounds(_case_dir(tmp_path, "case-9"), patch)


def test_report_export_and_sensitive_data_masking(tmp_path, monkeypatch):
    _check_health_and_excel_include_snapshot_observations(_case_dir(tmp_path, "case-11"))
    with monkeypatch.context() as patch:
        _check_preflight_resumes_with_mask_state_and_source_timestamp(_case_dir(tmp_path, "case-12"), patch)
    _check_preflight_counts_partial_unavailable_and_unbounded_masks(_case_dir(tmp_path, "case-13"))
