from types import SimpleNamespace

import pytest

from fwmigrate.application.errors import ValidationError
from fwmigrate.application.tsf.network import investigate_network
from fwmigrate.tsf.cli_snapshots import MAX_ROWS, SnapshotCollector
from fwmigrate.tsf.ha_fields import ha_value
from fwmigrate.tsf.vpn_investigation import VpnInvestigation


def table(widths, *rows):
    return "\n".join("".join(str(value).ljust(width) for value, width in zip(row, widths)).rstrip()
                     for row in rows)


def state_for(tmp_path, contents):
    path = tmp_path / "techsupport.txt"
    path.write_text(contents, encoding="utf-8")
    entry = SimpleNamespace(name=path.name, rel_path=path.name, abs_path=path)
    return SimpleNamespace(session_root=tmp_path, file_index={entry.rel_path: entry}, cancelled=False)


def test_routes_search_beyond_display_and_keep_router_and_capture(tmp_path):
    widths = [44, 40, 7, 11, 6, 19, 12]
    header = ["destination", "nexthop", "metric", "flags", "age", "interface", "next-AS"]
    default = ["0.0.0.0/0", "192.0.2.1", "10", "A S", "", "ethernet1/1", ""]
    specific = ["192.0.2.0/24", "192.0.2.1", "10", "A S", "", "ethernet1/1", ""]
    ipv6 = ["2001:db8::/32", "2001:db8::1", "10", "A S", "", "ethernet1/1", ""]
    text = "\n".join(["> show routing route", "VIRTUAL ROUTER: blue (id 1)",
                      table(widths, header, *([default] * (MAX_ROWS + 2)), specific),
                      "> show routing route", "VIRTUAL ROUTER: green (id 2)",
                      table(widths, header, specific, ipv6)])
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


def test_vpn_requires_consistent_explicit_identifiers_and_ha_keeps_unknown_peer(tmp_path):
    widths = [16, 7, 40, 129, 19, 9, 9, 26, 20]
    header = ["GwID/client IP", "TnID", "Peer-Address", "Tunnel(Gateway)", "Algorithm",
              "SPI(in)", "SPI(out)", "life(Sec/KB)", "remain-time(Sec)"]
    rows = [["1", "2", "198.51.100.1", "tunnel-a(gateway-a)", "aes256/sha256"],
            ["1", "2", "198.51.100.2", "tunnel-b(gateway-b)", "aes256/sha256"]]
    text = "\n".join(["> show vpn ipsec-sa", table(widths, header, *rows),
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


def test_observer_receives_rows_after_display_limit():
    seen = []
    collector = SnapshotCollector(observe=lambda kind, command, row: seen.append((kind, command, row)))
    reader = collector.source("techsupport.txt")
    reader.feed("> show interface management", 1)
    for number in range(2, MAX_ROWS + 4):
        reader.feed("Ip address: 192.0.2.1", number)
    assert len(seen) == MAX_ROWS + 2
    assert collector.result()[0]["Omitted"] == 2


def test_flow_name_matches_tunnel_without_joining_shared_peer():
    lookup = VpnInvestigation({"Tunnel": "tunnel-a", "Peer": "192.0.2.1"}, "capture")
    for name, peer, source in (("tunnel-a", "192.0.2.2", "capture"),
                               ("tunnel-b", "192.0.2.1", "capture"),
                               ("tunnel-a", "192.0.2.1", "other")):
        lookup.observe("VPN flows", "show vpn flow", {
            "Fields": {"Name": name, "Peer IP": peer}, "Source": source, "Capture": 1, "Line": 10,
        })
    assert lookup.matches == 1
    assert lookup.rows[0]["Matched identifiers"] == ["Tunnel"]
    assert lookup.rows[0]["Peer discrepancy"]


def test_ha_state_description_is_scoped_and_shared(tmp_path):
    assert ha_value("State", "active-primary (last transition 5 min ago)") == (
        "active-primary", "(last transition 5 min ago)")
    assert ha_value("State", "actively checking") is None
    state = state_for(tmp_path, "> show high-availability all\nLocal Information:\n"
                      "State: active (last transition 5 min ago)\nPeer Information:\n"
                      "State: passive (last transition 4 min ago)\n")
    rows = investigate_network(state, {"kind": "ha"})["rows"]
    assert [(r["Scope"], r["Value"]) for r in rows] == [("Local Information", "active"),
                                                       ("Peer Information", "passive")]
    assert all(r["Description"].startswith("(") for r in rows)
