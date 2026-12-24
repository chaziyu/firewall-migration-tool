from fwmigrate.vendors.juniper_srx.source_report import extract_juniper_source
from fwmigrate.vendors.juniper_srx.transcript import clean_junos_transcript


def test_clean_junos_transcript_returns_clean_config_unchanged():
    clean_set = (
        "# comment\n"
        "set system host-name srx1\n"
        "set security zones security-zone trust\n"
    )
    clean_hier = (
        "/* header */\n"
        "system {\n"
        "    host-name srx1;\n"
        "}\n"
    )
    assert clean_junos_transcript(clean_set) is clean_set
    assert clean_junos_transcript(clean_hier) is clean_hier


def test_clean_junos_transcript_preserves_line_numbers_and_idempotency():
    raw = (
        "{primary:node0}[edit]\r\n"
        "admin@srx-01# show | display set | no-more\r\n"
        "\x1b[0mset system host-name srx-01\r\n"
        "---(more 42%)---\r               \r"
        "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\r\n"
        "---(more)---\r\n"
        "set security zones security-zone untrust interfaces ge-0/0/0.0\r\n"
        "{primary:node0}[edit]\r\n"
        "admin@srx-01# \r\n"
    )
    cleaned = clean_junos_transcript(raw)
    assert clean_junos_transcript(cleaned) == cleaned
    lines = cleaned.splitlines()
    assert len(lines) == 8
    assert lines[0] == ""
    assert lines[1] == ""
    assert lines[2] == "set system host-name srx-01"
    assert lines[3] == "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24"
    assert lines[4] == ""
    assert lines[5] == "set security zones security-zone untrust interfaces ge-0/0/0.0"
    assert lines[6] == ""
    assert lines[7] == ""

    result = extract_juniper_source(raw)
    assert result.source_format == "junos_display_set"
    root = result.config.get_context("root")
    assert "ge-0/0/0" in root.interfaces
    assert "untrust" in root.zones

"""Regression tests for Juniper SRX extraction and validation refinements."""

from fwmigrate.vendors.juniper_srx.source_report import JuniperSRXSourceReporter


def test_snmp_v3_privacy_key_is_redacted():
    src = (
        "set snmp v3 usm local-engine user NTTSRX authentication-sha authentication-key AUTHSECRET123\n"
        "set snmp v3 usm local-engine user NTTSRX privacy-aes128 privacy-key PRIVSECRET456\n"
    )
    res = JuniperSRXSourceReporter().analyze_source(src)
    cmds = [cmd for inv in res.inventory_items for cmd in inv.commands]
    joined = "\n".join(str(cmd.values) for cmd in cmds)
    assert "AUTHSECRET123" not in joined
    assert "PRIVSECRET456" not in joined


def test_nat_destination_pool_default_routing_instance_resolves():
    src = (
        "set security nat destination pool web_pool routing-instance default\n"
        "set security nat destination pool web_pool address 172.16.100.22/32\n"
    )
    res = JuniperSRXSourceReporter().analyze_source(src)
    errors = [i for i in res.validation.issues if i.severity == "error"]
    assert not any(i.reference == "default" for i in errors)


def test_apply_groups_cluster_node_macro_warns_instead_of_error():
    src = (
        "set groups node0 system host-name srx-0\n"
        "set groups node1 system host-name srx-1\n"
        'set apply-groups "${node}"\n'
    )
    res = JuniperSRXSourceReporter().analyze_source(src)
    assert not any(i.code == "GROUP_NOT_FOUND" for i in res.validation.issues)
    cluster_issues = [i for i in res.validation.issues if i.code == "CLUSTER_DYNAMIC_GROUP"]
    assert len(cluster_issues) == 1
    assert cluster_issues[0].severity == "warning"


def test_address_book_dns_name_ipv4_only_is_extracted():
    src = "set security address-book global address app_fqdn dns-name app.example.com ipv4-only\n"
    res = JuniperSRXSourceReporter().analyze_source(src)
    addr = res.config.contexts["root"].address_books["global"].addresses["app_fqdn"]
    assert addr.fqdn == "app.example.com"
    assert addr.source_attributes.get("dns_ip_family") == "ipv4-only"
    assert not any(cmd.status.value == "PARTIAL" for inv in res.inventory_items for cmd in inv.commands)


def test_static_route_multi_next_hop_extracts_all_hops():
    src = "set routing-options static route 10.212.128.0/24 next-hop [ 10.16.2.10 10.16.2.20 ]\n"
    res = JuniperSRXSourceReporter().analyze_source(src)
    routes = res.config.contexts["root"].routes
    assert len(routes) == 1
    assert [nh.value for nh in routes[0].next_hops] == ["10.16.2.10", "10.16.2.20"]
    assert not any(cmd.status.value == "PARTIAL" for inv in res.inventory_items for cmd in inv.commands)


def test_policy_source_identity_and_then_reject_are_extracted():
    src = (
        "set security zones security-zone trust\n"
        "set security zones security-zone untrust\n"
        "set security policies from-zone trust to-zone untrust policy p1 match source-address any\n"
        "set security policies from-zone trust to-zone untrust policy p1 match destination-address any\n"
        "set security policies from-zone trust to-zone untrust policy p1 match application any\n"
        "set security policies from-zone trust to-zone untrust policy p1 match source-identity any\n"
        "set security policies from-zone trust to-zone untrust policy p1 then reject\n"
    )
    res = JuniperSRXSourceReporter().analyze_source(src)
    pol = res.config.contexts["root"].policies[0]
    assert pol.action == "reject"
    assert pol.source_identities == ["any"]
    assert not any(cmd.status.value == "PARTIAL" for inv in res.inventory_items for cmd in inv.commands)
