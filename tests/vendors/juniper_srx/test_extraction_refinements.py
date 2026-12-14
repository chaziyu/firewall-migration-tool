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
