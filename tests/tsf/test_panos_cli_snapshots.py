import io
from pathlib import Path

from openpyxl import load_workbook

from fwmigrate.application.tsf.export import export_tsf_health_report
from fwmigrate.application.tsf.health import evaluate_tsf_health
from fwmigrate.tsf.cli_snapshots import MAX_ROWS, SnapshotCollector, snapshot_report_rows
from fwmigrate.tsf.extractor import cleanup_session, validate_and_extract
from fwmigrate.tsf.indexer import build_file_index, drop_index
from tests.support.analysis import make_zip_bytes


def table(widths, header, *rows):
    def format_row(values):
        return "".join(str(value).ljust(width) for value, width in zip(values, widths)).rstrip()

    return "\n".join(format_row(values) for values in (header, *rows))


def capture(text):
    collector = SnapshotCollector()
    reader = collector.source("tmp/cli/techsupport.txt")
    for line_no, line in enumerate(text.splitlines(), 1):
        reader.feed(line, line_no)
    return collector


def test_captured_tables_preserve_scope_and_source_lines():
    hardware = table(
        [24, 6, 30, 20], ["name", "id", "speed/duplex/state", "mac address"],
        ["ethernet1/1", "1", "1000/full/up", "00:11:22:33:44:55"],
    )
    logical = table(
        [26, 6, 22, 24, 25, 7, 24], ["name", "id", "vsys", "zone", "forwarding", "tag", "address"],
        ["ethernet1/1.10", "2", "vsys1", "trust", "vr:default", "10", "192.0.2.1/24"],
    )
    routes = table(
        [44, 40, 7, 11, 6, 19, 12], ["destination", "nexthop", "metric", "flags", "age", "interface", "next-AS"],
        ["192.0.2.0/24", "192.0.2.1", "10", "A S", "", "ethernet1/1", ""],
    )
    ike = table(
        [16, 40, 64, 14, 22, 22, 16, 16, 8, 8, 8, 8],
        ["GwID/client IP", "Peer-Address", "Gateway Name", "Role", "Mode", "Algorithm", "Established", "Expiration", "V", "ST", "Xt", "Phase2"],
        ["1", "198.51.100.1", "gateway-a", "initiator", "main", "aes256/sha256", "", "", "1", "Established", "", ""],
    )
    ipsec = table(
        [16, 7, 40, 129, 19, 9, 9, 26, 20],
        ["GwID/client IP", "TnID", "Peer-Address", "Tunnel(Gateway)", "Algorithm", "SPI(in)", "SPI(out)", "life(Sec/KB)", "remain-time(Sec)"],
        ["1", "2", "198.51.100.1:4500", "tunnel-a:1(gateway-a)", "aes256/sha256", "", "", "", ""],
    )
    flow = table(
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


def test_unknown_formats_limits_and_secrets_are_not_returned():
    collector = capture("\n".join([
        "> show interface management",
        "Ip address: not-an-address",
        "Password: synthetic-secret",
        *(["Ip address: 192.0.2.1"] * (MAX_ROWS + 2)),
        "> show vpn flow",
        "unrecognized output synthetic-secret",
    ]))
    groups = {g["Kind"]: g for g in collector.result()}
    assert len(groups["Management"]["Rows"]) == MAX_ROWS
    assert groups["Management"]["Omitted"] == 2
    assert groups["VPN flows"]["Rows"] == []
    assert groups["VPN flows"]["Sources"][0]["Line"] > 1
    assert "synthetic-secret" not in str(snapshot_report_rows(collector.result()))


def test_ike_v2_state_and_unknown_address_scope():
    ike = table(
        [16, 40, 64, 8, 6, 22, 16, 16, 8, 8, 12],
        ["Gateway ID", "Peer-Address", "Gateway Name", "Role", "SN", "Algorithm",
         "Established", "Expiration", "Xt", "Child", "ST"],
        ["1", "2001:db8::1", "gateway-a", "init", "1", "aes256/sha256",
         "", "", "0", "0", "Init None"],
    )
    groups = capture("\n".join([
        "> show vpn ike-sa", "IKEv2 SAs", ike,
        "> show interface management", "Ipv6 address: fe80::1%synthetic-secret/64",
    ])).result()
    ike_group = next(g for g in groups if g["Kind"] == "IKE SAs")
    fields = ike_group["Rows"][0]["Fields"]
    assert fields["Version"] == "IKEv2"
    assert fields["Peer"] == "2001:db8::1"
    assert fields["State"] == "Init None"
    assert "synthetic-secret" not in str(groups)


def test_health_and_excel_include_snapshot_observations(tmp_path: Path):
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
