from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_vpn import VpnClauses


def test_group_policy_settings_keep_scopes_and_existing_acl_bindings():
    clauses = VpnClauses()
    clauses.read("group-policy Example attributes", False)
    assert clauses.read("vpn-tunnel-protocol ikev2 ssl-client", True)["values"] == ["ikev2", "ssl-client"]
    assert clauses.read("vpn-filter value ExampleAcl", True)["field"] == "vpn-filter value"
    assert clauses.acls == {"ExampleAcl"}
    assert clauses.read("webvpn", True, indent=1) is None
    row = clauses.read("anyconnect ssl rekey time none", True, indent=2)
    assert row["field"] == "anyconnect" and row["values"] == ["ssl", "rekey", "time", "none"]
    assert clauses.read("vpn-idle-timeout 30", True, indent=2) is None
    assert clauses.read("vpn-idle-timeout 30", True, indent=1)["values"] == ["30"]
    assert clauses.read("anyconnect ssl rekey time none", True, indent=1) is None
    assert clauses.read("banner do-not-export", True, indent=1) is None


def test_tunnel_group_attributes_are_scoped_and_reject_secret_forms():
    clauses = VpnClauses()
    clauses.read("tunnel-group Example general-attributes", False)
    assert clauses.read("address-pool Pool1", True)["values"] == ["Pool1"]
    assert clauses.read("authentication-server-group Radius LOCAL", True)["values"] == ["Radius", "LOCAL"]
    assert clauses.read("ipsec pre-shared-key secret", True) is None
    clauses.read("tunnel-group Example webvpn-attributes", False)
    assert clauses.read("group-alias Example enable", True)["field"] == "group-alias"
    assert clauses.read("address-pool Pool1", True) is None
