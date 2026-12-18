from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.security_audit import find_fortigate_exposure, run_fortigate_quick_audit


BASE = """config system global
    set admin-sport 8443
    set admin-ssh-port 8822
end
config system interface
    edit "wan1"
        set ip 8.8.8.8 255.255.255.0
        set role wan
        set allowaccess https ssh
    next
    edit "wan2"
        set ip 192.168.10.2 255.255.255.0
        set role wan
        set allowaccess https
    next
    edit "transit"
        set ip 9.9.9.9 255.255.255.252
        set role lan
        set allowaccess https ssh
    next
    edit "disabled"
        set ip 1.1.1.1 255.255.255.0
        set role wan
        set status down
        set allowaccess https
    next
end
"""


def config(extra=""):
    return extract_fortigate_config(parse_fortigate_config(BASE + extra)).config


def test_lan_transit_not_public_and_private_wan_no_probe():
    source = config()
    rows = {r["interface"]: r for r in find_fortigate_exposure(source)}
    assert set(rows) == {"wan1", "wan2"}
    assert rows["wan1"]["severity"] == "critical"
    assert rows["wan1"]["display_protocols"] == ["HTTPS (8443)", "SSH (8822)"]
    assert rows["wan2"]["severity"] == "warn"
    assert rows["wan2"]["targets"] == []
    assert any(f["category"] == "Internal Management on Public-Format IP"
               for f in run_fortigate_quick_audit(source)["findings"])


def test_local_in_only_matches_actual_admin_ports():
    extra = """config firewall service custom
    edit "admin-https"
        set tcp-portrange 8443
    next
end
config firewall local-in-policy
    edit 1
        set intf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set service "PING"
        set schedule "always"
    next
    edit 2
        set intf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action deny
        set service "admin-https"
        set schedule "always"
    next
end
"""
    row = next(r for r in find_fortigate_exposure(config(extra)) if r["interface"] == "wan1")
    assert row["severity"] == "critical"
    assert row["restricted"] is False
    assert [t["port"] for t in row["targets"]] == [8822]


def test_vip_group_range_requires_matching_ingress_and_tcp_service():
    extra = """config firewall vip
    edit "test-vip"
        set extip 8.8.8.9
        set extintf "wan1"
        set mappedip "10.0.0.10"
        set portforward enable
        set protocol tcp
        set extport 21-23
        set mappedport 21-23
    next
end
config firewall vipgrp
    edit "test-group"
        set interface "wan1"
        set member "test-vip"
    next
end
config firewall policy
    edit 1
        set srcintf "wan1"
        set dstintf "transit"
        set srcaddr "all"
        set dstaddr "test-group"
        set service "SSH"
        set schedule "always"
        set action accept
    next
end
"""
    rows = [r for r in find_fortigate_exposure(config(extra)) if r["interface"].startswith("VIP:")]
    assert len(rows) == 1
    assert rows[0]["display_protocols"] == ["SSH (22) → 10.0.0.10"]
    assert rows[0]["severity"] == "critical"
    assert rows[0]["targets"][0]["port"] == 22
    assert not any(r["interface"].startswith("VIP:") for r in
                   find_fortigate_exposure(config(extra.replace('set srcintf "wan1"', 'set srcintf "wan2"'))))
