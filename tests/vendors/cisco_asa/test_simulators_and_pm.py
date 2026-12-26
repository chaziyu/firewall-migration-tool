from __future__ import annotations

import io
import json

from fwmigrate.analysis.configuration.diff import diff_cisco_asa_configs
from fwmigrate.analysis.maintenance.checklist import evaluate_cisco_asa_pm_checklist
from fwmigrate.analysis.traffic.packet_trace import trace_cisco_asa_packet
from fwmigrate.analysis.traffic.policy_lookup import evaluate_cisco_asa_policy_lookup
from fwmigrate.analysis.traffic.route_lookup import lookup_cisco_asa_route
from fwmigrate.source_reporting.pm_excel import export_pm_checklist_excel
from fwmigrate.vendors.cisco_asa.source_report import CiscoASASourceReporter
from fwmigrate.web import create_app


def _analyze(text: str):
    return CiscoASASourceReporter().analyze_source(text)

_SAMPLE_ASA_A = """\
ASA Version 9.16(4)
hostname asa-core-1
names
name 10.50.0.0 CORP_NET
!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.248
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.10.1 255.255.255.0
!
interface GigabitEthernet0/2
 nameif dmz
 security-level 50
 ip address 172.16.10.1 255.255.255.0
!
same-security-traffic permit inter-interface
!
object network WEB_SRV
 host 172.16.10.20
 nat (dmz,outside) static 203.0.113.5
!
object network LAN_NET
 subnet 10.10.10.0 255.255.255.0
 nat (inside,outside) dynamic interface
!
object-group network CORP_SERVERS
 network-object object WEB_SRV
 network-object CORP_NET 255.255.0.0
!
object-group service WEB_PORTS tcp
 port-object eq www
 port-object eq https
!
access-list OUTSIDE_IN extended permit tcp any object WEB_SRV object-group WEB_PORTS
access-list OUTSIDE_IN extended deny ip any any
access-list INSIDE_IN extended permit ip object LAN_NET any
!
access-group OUTSIDE_IN in interface outside
access-group INSIDE_IN in interface inside
!
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
route inside 10.50.0.0 255.255.0.0 10.10.10.254 5
route inside 10.50.10.0 255.255.255.0 10.10.10.253 10
!
crypto ikev1 policy 10
 authentication pre-share
 encryption 3des
 hash sha
 group 2
!
ntp server 10.10.10.10
logging host inside 10.10.10.11
"""

_SAMPLE_ASA_B = """\
ASA Version 9.16(4)
hostname asa-core-1
names
name 10.50.0.0 CORP_NET
!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.248
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.10.1 255.255.255.0
!
interface GigabitEthernet0/2
 nameif dmz
 security-level 50
 ip address 172.16.10.1 255.255.255.0
!
object network WEB_SRV
 host 172.16.10.21
!
object network NEW_APP
 host 172.16.10.30
!
access-list OUTSIDE_IN extended permit tcp any object WEB_SRV eq https
access-list OUTSIDE_IN extended deny ip any any
!
access-group OUTSIDE_IN in interface outside
!
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
route dmz 192.168.50.0 255.255.255.0 172.16.10.254 1
"""


def test_asa_route_lookup_lpm_and_connected():
    analysis = _analyze(_SAMPLE_ASA_A)

    connected = lookup_cisco_asa_route(analysis.config, "10.10.10.42", derived=analysis.derived)
    assert connected["valid"] is True
    assert connected["winner"]["type"] == "Connected"
    assert connected["winner"]["interface"] == "inside"
    assert connected["winner"]["ad"] == 0

    lpm = lookup_cisco_asa_route(analysis.config, "10.50.10.99", derived=analysis.derived)
    assert lpm["valid"] is True
    assert lpm["winner"]["destination"] == "10.50.10.0/24"
    assert lpm["winner"]["gateway"] == "10.10.10.253"
    assert len(lpm["candidates"]) >= 3  # /24, /16, /0

    bad = lookup_cisco_asa_route(analysis.config, "not-an-ip", derived=analysis.derived)
    assert bad["valid"] is False


def test_asa_policy_lookup_acl_and_security_level():
    analysis = _analyze(_SAMPLE_ASA_A)

    hit = evaluate_cisco_asa_policy_lookup(
        analysis.config,
        src_iface="outside",
        dst_iface="dmz",
        src_addr="1.2.3.4",
        dst_addr="172.16.10.20",
        protocol="tcp",
        dst_port="443",
    )
    assert hit["matched"] is True
    assert hit["action"] == "ALLOW"
    assert hit["match"]["acl_name"] == "OUTSIDE_IN"
    assert len(hit["shadowed"]) == 1  # implicit explicit deny line

    deny = evaluate_cisco_asa_policy_lookup(
        analysis.config,
        src_iface="outside",
        dst_iface="dmz",
        src_addr="1.2.3.4",
        dst_addr="172.16.10.20",
        protocol="tcp",
        dst_port="22",
    )
    assert deny["matched"] is True
    assert deny["action"] == "DENY"

    # dmz (sec 50) has no inbound ACL -> higher security-level to outside (sec 0) is allowed
    sec_allow = evaluate_cisco_asa_policy_lookup(
        analysis.config,
        src_iface="dmz",
        dst_iface="outside",
        src_addr="172.16.10.20",
        dst_addr="8.8.8.8",
        protocol="tcp",
        dst_port="443",
    )
    assert sec_allow["matched"] is False
    assert sec_allow["action"] == "ALLOW"


def test_asa_packet_trace_vip_and_snat():
    analysis = _analyze(_SAMPLE_ASA_A)

    inbound_vip = trace_cisco_asa_packet(
        analysis.config,
        derived=analysis.derived,
        src_ip="8.8.8.8",
        dst_ip="203.0.113.5",
        dst_port="443",
        protocol="tcp",
    )
    assert inbound_vip["valid"] is True
    assert inbound_vip["verdict"] == "ALLOW"
    assert "172.16.10.20" in inbound_vip["nat"]
    assert "dmz" in inbound_vip["egress"]

    outbound_snat = trace_cisco_asa_packet(
        analysis.config,
        derived=analysis.derived,
        src_ip="10.10.10.25",
        dst_ip="8.8.4.4",
        dst_port="443",
        protocol="tcp",
    )
    assert outbound_snat["valid"] is True
    assert outbound_snat["verdict"] == "ALLOW"
    assert "SNAT" in outbound_snat["nat"]


def test_asa_config_diff():
    a = _analyze(_SAMPLE_ASA_A)
    b = _analyze(_SAMPLE_ASA_B)
    diff = diff_cisco_asa_configs(a.config, b.config, before_name="before.cfg", after_name="after.cfg")

    assert diff["vendor"] == "cisco_asa"
    assert diff["has_diff"] is True
    assert diff["summary"]["added"] > 0
    assert diff["summary"]["modified"] > 0
    assert diff["summary"]["removed"] > 0
    domain_names = {d["name"] for d in diff["domains"]}
    assert {"ACL Rules", "Static Routes", "Objects & Groups"} <= domain_names


def test_asa_pm_checklist_and_excel():
    analysis = _analyze(_SAMPLE_ASA_A)
    pm = evaluate_cisco_asa_pm_checklist(analysis.config, analysis.derived)
    assert pm["vendor"] == "cisco_asa"
    assert pm["hostname"] == "asa-core-1"
    assert pm["summary"]["total"] >= 10
    statuses = {r["no"]: r["status"] for r in pm["rows"]}
    assert statuses["3.1"] == "Warn"  # name aliases present
    assert statuses["4.1"] == "Pass"  # ntp configured
    assert statuses["4.2"] == "Pass"  # logging configured

    xlsx = export_pm_checklist_excel(pm)
    assert xlsx[:2] == b"PK"


def test_asa_phase4_web_endpoints():
    app = create_app({"TESTING": True})
    client = app.test_client()
    src_payload = {
        "source_vendor": "cisco_asa",
        "source": {"vendor": "cisco_asa", "source_text": _SAMPLE_ASA_A},
    }

    r_route = client.post("/api/source/route-lookup", json={**src_payload, "dest_ip": "10.50.10.5"})
    assert r_route.status_code == 200
    assert r_route.get_json()["winner"]["destination"] == "10.50.10.0/24"

    r_pol = client.post(
        "/api/source/policy-lookup",
        json={**src_payload, "src_iface": "outside", "dst_iface": "dmz", "src_addr": "1.1.1.1", "dst_addr": "172.16.10.20", "protocol": "tcp/443"},
    )
    assert r_pol.status_code == 200
    assert r_pol.get_json()["action"] == "ALLOW"

    r_trace = client.post(
        "/api/source/packet-trace",
        json={**src_payload, "src_ip": "8.8.8.8", "dst_ip": "203.0.113.5", "dst_port": "443", "protocol": "tcp"},
    )
    assert r_trace.status_code == 200
    assert r_trace.get_json()["verdict"] == "ALLOW"

    r_diff = client.post(
        "/api/source/config-diff",
        data={
            "source_vendor": "cisco_asa",
            "source": json.dumps({"vendor": "cisco_asa", "source_text": _SAMPLE_ASA_A}),
            "compare_file": (io.BytesIO(_SAMPLE_ASA_B.encode("utf-8")), "after.cfg"),
        },
        content_type="multipart/form-data",
    )
    assert r_diff.status_code == 200
    assert r_diff.get_json()["has_diff"] is True

    r_pm = client.post("/api/source/pm-lookup", json=src_payload)
    assert r_pm.status_code == 200
    assert r_pm.get_json()["vendor"] == "cisco_asa"

    r_pm_xls = client.post("/api/source/pm-lookup/export", json=src_payload)
    assert r_pm_xls.status_code == 200
    assert r_pm_xls.data[:2] == b"PK"

def test_asa_tunneled_default_is_not_ranked_as_ordinary_route():
    analysis = _analyze(_SAMPLE_ASA_A + "\nroute inside 0.0.0.0 0.0.0.0 10.10.10.254 tunneled\n")
    result = lookup_cisco_asa_route(analysis.config, "203.0.113.50", derived=analysis.derived)
    assert result["winner"] is not None and result["winner"]["type"] != "Tunneled"
    assert any(row["type"] == "Tunneled" and row["effective_state"] == "CONDITIONAL_ONLY" for row in result["candidates"])


def test_asa_trace_enforces_outbound_implicit_deny_and_default_ingress():
    for inbound in (True, False):
        source = _SAMPLE_ASA_A if inbound else _SAMPLE_ASA_A.replace("access-group INSIDE_IN in interface inside", "")
        analysis = _analyze(source + "\naccess-list OUTSIDE_OUT extended permit tcp any any eq 22\naccess-group OUTSIDE_OUT out interface outside\n")
        result = trace_cisco_asa_packet(analysis.config, derived=analysis.derived, src_ip="10.10.10.25", dst_ip="8.8.4.4", dst_port="443")
        assert result["verdict"] == "DENY"
        assert "Outbound ACL" in result["policy"]


def test_asa_trace_ignores_unbound_acl():
    source = _SAMPLE_ASA_A.replace("access-group OUTSIDE_IN in interface outside", "").replace("access-group INSIDE_IN in interface inside", "")
    analysis = _analyze(source)
    result = trace_cisco_asa_packet(analysis.config, derived=analysis.derived, src_ip="8.8.8.8", dst_ip="203.0.113.5")
    assert result["verdict"] == "DENY"
