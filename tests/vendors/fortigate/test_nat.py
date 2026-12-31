import unittest
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANSettings, FGSDWANMember, FGSDWANZone
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from tests.support.fortigate import transform_fortigate_nat as transform_nat
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

from fwmigrate.vendors.fortigate.model.nat.ip_pool import FGIPPool


class NatSemanticsTest(unittest.TestCase):
    def _nat(self, interface: FGInterface):
        return transform_nat(
            FortiGateConfig(
                network={"interfaces": [interface]},
                firewall={
                    "firewall_policies": [
                        FGFirewallPolicy(
                            policy_id=1,
                            nat="enable",
                            dstintf=[interface.name],
                        )
                    ],
                },
            )
        )[0]

    def _policy_nat(self, policy: FGFirewallPolicy, *, interfaces=(), ip_pools=()):
        return transform_nat(
            FortiGateConfig(
                network={"interfaces": list(interfaces)},
                nat={"ip_pools": list(ip_pools)},
                firewall={"firewall_policies": [policy]},
            )
        )[0]

    def test_static_and_cidr_addresses(self):
        for value in ("103.230.127.102 255.255.255.0", "103.230.127.102/24"):
            result = self._nat(FGInterface(name="wan1", ip=value))
            self.assertEqual(result.translated_addresses, ("103.230.127.102",))
            self.assertEqual(result.issues, ())

    def test_missing_address_has_specific_issue(self):
        result = self._nat(FGInterface(name="wan1"))
        self.assertEqual(result.translated_addresses, ())
        self.assertIn("no explicitly configured IPv4 address", result.issues[0])

    def test_dynamic_modes_have_specific_issues(self):
        for mode in ("dhcp", "pppoe"):
            result = self._nat(FGInterface(name="wan1", mode=mode))
            self.assertEqual(result.translated_addresses, ())
            self.assertIn(f"dynamic addressing mode '{mode}'", result.issues[0])

    def test_any_interface_address_nat_is_runtime_dependent(self):
        result = self._policy_nat(
            FGFirewallPolicy(policy_id=1, nat="enable", dstintf=["any"])
        )
        self.assertEqual(result.translation_type, "interface_address")
        self.assertEqual(result.translated_addresses, ())
        self.assertEqual(
            result.issues,
            (
                "Outgoing interface 'any' is non-specific; interface-address "
                "SNAT depends on the runtime egress path and cannot be "
                "derived deterministically.",
            ),
        )

    def test_any_interface_casing_has_same_semantics(self):
        result = self._policy_nat(
            FGFirewallPolicy(policy_id=1, nat="enable", dstintf=["ANY"])
        )
        self.assertEqual(result.translated_addresses, ())
        self.assertIn("is non-specific", result.issues[0])
        self.assertNotIn("dynamic", result.issues[0])

    def test_specific_interface_has_no_non_specific_warning(self):
        result = self._nat(FGInterface(name="wan1", ip="192.0.2.1 255.255.255.0"))
        self.assertFalse(any("non-specific" in issue for issue in result.issues))

    def test_ip_pool_nat_does_not_use_interface_address_warning(self):
        result = self._policy_nat(
            FGFirewallPolicy(
                policy_id=1,
                nat="enable",
                dstintf=["any"],
                ippool="enable",
                poolname=["POOL1"],
            ),
            ip_pools=[FGIPPool(name="POOL1", type="overload", startip="198.51.100.10", endip="198.51.100.10", explicit_fields={"type"})],
        )
        self.assertEqual(result.translation_type, "ip_pool")
        self.assertEqual(result.translated_addresses, ("198.51.100.10",))
        self.assertFalse(any("non-specific" in issue for issue in result.issues))

    def test_nat64_uses_its_pool_without_ordinary_nat(self):
        result = self._policy_nat(
            FGFirewallPolicy(policy_id=1, nat64="enable", poolname=["POOL64"]),
            ip_pools=[FGIPPool(name="POOL64", type="overload", startip="198.51.100.10", endip="198.51.100.20", explicit_fields={"type"})],
        )

        self.assertEqual(result.translation_type, "nat64_ip_pool")
        self.assertEqual(result.translated_addresses, ("198.51.100.10-198.51.100.20",))

    def test_explicit_nat_and_nat64_are_derived_separately(self):
        rows = transform_nat(FortiGateConfig(
            nat={
                "ip_pools": [FGIPPool(name="POOL1", type="overload", startip="198.51.100.10", endip="198.51.100.10", explicit_fields={"type"})],
            },
            firewall={
                "firewall_policies": [FGFirewallPolicy(nat="enable", nat64="enable", ippool="enable", poolname=["POOL1"])],
            },
        ))

        self.assertEqual(
            [row.translation_type for row in rows],
            ["ip_pool", "nat64_ip_pool"],
        )

    def test_nat64_without_pool_keeps_a_review_row(self):
        result = self._policy_nat(FGFirewallPolicy(policy_id=1, nat64="enable"))

        self.assertEqual(result.translation_type, "nat64_ip_pool")
        self.assertEqual(result.translated_addresses, ())
        self.assertTrue(any("No deterministic NAT64" in issue for issue in result.issues))

    def test_nat46_and_ipsec_nat_are_manual_review_modes(self):
        cases = (
            (FGFirewallPolicy(policy_id=1, nat46="enable", poolname6=["V6POOL"]), "nat46", "V6POOL"),
            (FGFirewallPolicy(policy_id=2, natinbound="enable"), "IPsec NAT controls", None),
            (FGFirewallPolicy(policy_id=3, natoutbound="enable"), "IPsec NAT controls", None),
            (FGFirewallPolicy(policy_id=4, natip="192.0.2.4"), "IPsec NAT controls", None),
        )
        for policy, mode, pool in cases:
            with self.subTest(policy=policy.policy_id):
                result = self._policy_nat(policy)
                self.assertIn(mode, result.issues[0])
                self.assertTrue(result.translation_type.startswith("unsupported_"))
                self.assertEqual(result.translated_addresses, ())
                self.assertEqual(result.pool_names, (pool,) if pool else ())

    def test_nat46_does_not_fall_through_ordinary_nat(self):
        rows = transform_nat(FortiGateConfig(firewall={"firewall_policies": [FGFirewallPolicy(nat="enable", nat46="enable")]}))
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0].translation_type.startswith("unsupported_"))

    def test_incomplete_pool_endpoints_are_not_translations(self):
        for pool in (
            FGIPPool(name="POOL1", type="overload", startip="198.51.100.10", explicit_fields={"type"}),
            FGIPPool(name="POOL1", type="overload", endip="198.51.100.20", explicit_fields={"type"}),
        ):
            with self.subTest(pool=pool):
                result = self._policy_nat(
                    FGFirewallPolicy(nat="enable", ippool="enable", poolname=["POOL1"]),
                    ip_pools=[pool],
                )
                self.assertEqual(result.translated_addresses, ())
                self.assertTrue(any("only one explicitly configured" in issue for issue in result.issues))

    def test_nat64_pool_explicitly_disabling_nat64_is_reviewed(self):
        result = self._policy_nat(
            FGFirewallPolicy(nat64="enable", poolname=["POOL1"]),
            ip_pools=[FGIPPool(name="POOL1", startip="198.51.100.10", endip="198.51.100.10", nat64="disable")],
        )
        self.assertEqual(result.translated_addresses, ("198.51.100.10",))
        self.assertTrue(any("explicitly disables NAT64" in issue for issue in result.issues))

    def test_unknown_interface_keeps_existing_warning(self):
        result = self._policy_nat(
            FGFirewallPolicy(policy_id=1, nat="enable", dstintf=["missing"])
        )
        self.assertIn("Outgoing interface/zone 'missing' was not found.", result.issues)

    def test_malformed_address_is_previewed_without_repair(self):
        source = "source static any any destination static " + "103.230.127.102 " * 40
        result = self._nat(FGInterface(name="wan1", ip=source))
        message = result.issues[0]
        self.assertEqual(result.translated_addresses, ())
        self.assertIn("explicit 'ip' value that could not be parsed", message)
        self.assertIn("...", message)
        self.assertNotIn(source, message)
        self.assertNotIn("103.230.127.102 " * 10, message)

    def test_sdwan_interface_nat_index_is_vdom_scoped(self):
        rows = transform_nat(
            FortiGateConfig(
                network={
                    "interfaces": [
                        FGInterface(name="wan-a", vdom="a", ip="192.0.2.1/24"),
                        FGInterface(name="wan-b", vdom="b", ip="198.51.100.1/24"),
                    ],
                    "sdwan_settings": [
                        FGSDWANSettings(
                            vdom="a",
                            zones=[FGSDWANZone(name="overlay")],
                            members=[FGSDWANMember(interface="wan-a", zone="overlay")],
                        ),
                        FGSDWANSettings(
                            vdom="b",
                            zones=[FGSDWANZone(name="overlay")],
                            members=[FGSDWANMember(interface="wan-b", zone="overlay")],
                        ),
                    ],
                },
                firewall={
                    "firewall_policies": [
                        FGFirewallPolicy(policy_id=1, vdom="a", nat="enable", dstintf=["overlay"]),
                        FGFirewallPolicy(policy_id=2, vdom="b", nat="enable", dstintf=["overlay"]),
                    ],
                },
            )
        )

        by_vdom = {row.vdom: row for row in rows}
        self.assertEqual(by_vdom["a"].egress_interfaces, ("wan-a",))
        self.assertEqual(by_vdom["a"].translated_addresses, ("192.0.2.1",))
        self.assertEqual(by_vdom["b"].egress_interfaces, ("wan-b",))
        self.assertEqual(by_vdom["b"].translated_addresses, ("198.51.100.1",))


if __name__ == "__main__":
    unittest.main()



class Phase2SemanticTest(unittest.TestCase):

    def _policy_nat(self, policy, *, interfaces=(), ip_pools=()):
        return transform_nat(FortiGateConfig(network={"interfaces": list(interfaces)}, nat={"ip_pools": list(ip_pools)}, firewall={"firewall_policies": [policy]}))[0]








    def test_ambiguous_interface_nat_has_no_address(self):
        config = FortiGateConfig(
            network={
                "interfaces": [
                    FGInterface(name="port1", ip="192.0.2.1/24"),
                    FGInterface(name="port2", ip="192.0.2.2/24"),
                ],
            },
            firewall={
                "firewall_policies": [
                    FGFirewallPolicy(
                        policy_id=1,
                        nat="enable",
                        dstintf=["port1", "port2"],
                    )
                ],
            },
        )

        result = transform_nat(config)[0]

        self.assertEqual(result.egress_interfaces, ("port1", "port2"))
        self.assertEqual(result.translated_addresses, ())
        self.assertTrue(result.issues)

    def test_cli_nat64_pool_source_reaches_derived_translation(self):
        analysis = FortiGateSourceReporter().analyze_source('''config firewall ippool
    edit "POOL64"
        set startip 198.51.100.10
        set endip 198.51.100.20
        set nat64 enable
    next
end
config firewall policy
    edit 64
        set nat64 enable
        set ippool enable
        set poolname "POOL64"
    next
end
''')
        policy = analysis.extracted.config.firewall.firewall_policies[0]

        self.assertIsNone(policy.nat)
        self.assertEqual(policy.nat64, "enable")
        self.assertIn("nat64", policy.explicit_fields)
        self.assertEqual(analysis.derived.nat[0].translation_type, "nat64_ip_pool")

    def test_ip_pool_pat_requires_explicit_overload_and_rejects_other_modes(self):
        policy = FGFirewallPolicy(policy_id=10, nat="enable", ippool="enable", poolname=["POOL"])
        for pool_type in (None, "one-to-one", "fixed-port-range", "port-block-allocation",
                          "cgn-resource-allocation", "future-mode"):
            pool = FGIPPool(name="POOL", type=pool_type, startip="198.51.100.1",
                            endip="198.51.100.2", explicit_fields={"type"} if pool_type else set())
            row = self._policy_nat(policy, ip_pools=[pool])
            self.assertEqual(row.translated_addresses, ("198.51.100.1-198.51.100.2",))
            self.assertTrue(row.issues)
            self.assertEqual(row.pool_names, ("POOL",))
        overload = self._policy_nat(policy, ip_pools=[FGIPPool(name="POOL", type="overload",
            startip="198.51.100.1", endip="198.51.100.2", explicit_fields={"type"})])
        self.assertEqual(overload.pool_types, ("overload",))
        self.assertFalse(overload.issues)

    def test_ip_pool_pat_rejects_translation_affecting_settings(self):
        pool = FGIPPool(name="POOL", type="overload", startip="198.51.100.1", endip="198.51.100.2",
                        source_startip="10.0.0.1", explicit_fields={"type", "source_startip"})
        row = self._policy_nat(FGFirewallPolicy(nat="enable", ippool="enable", poolname=["POOL"]), ip_pools=[pool])
        self.assertEqual(row.translated_addresses, ("198.51.100.1-198.51.100.2",))
        self.assertTrue(any("source_startip" in issue for issue in row.issues))

    def test_disabled_policy_nat_evidence_is_preserved_and_flagged(self):
        row = self._policy_nat(FGFirewallPolicy(policy_id=1, nat="enable", status="disable", dstintf=["wan"]),
                               interfaces=[FGInterface(name="wan", ip="192.0.2.1/24")])
        self.assertTrue(row.policy_disabled)
        self.assertEqual(row.translated_addresses, ("192.0.2.1",))
        self.assertTrue(any("explicitly disabled" in issue for issue in row.issues))

    def test_ip_pool_pat_preserves_unknown_settings_as_review_evidence(self):
        pool = FGIPPool(name="POOL", type="overload", startip="198.51.100.1", endip="198.51.100.1",
                        raw_extra={"future_nat_option": "on"}, explicit_fields={"type"})
        row = self._policy_nat(FGFirewallPolicy(nat="enable", ippool="enable", poolname=["POOL"]), ip_pools=[pool])
        self.assertTrue(any("future_nat_option" in issue for issue in row.issues))
        self.assertEqual(row.translated_addresses, ("198.51.100.1",))

    def test_cli_ip_pool_type_and_unknown_options_reach_nat_transform(self):
        analysis = FortiGateSourceReporter().analyze_source('''config firewall ippool
    edit "PAT"
        set type overload
        set startip 198.51.100.10
        set endip 198.51.100.10
        set port-block-allocation enable
    next
end
config firewall policy
    edit 90
        set nat enable
        set ippool enable
        set poolname "PAT"
        set dstintf "wan"
    next
end
''')
        pool = analysis.extracted.config.nat.ip_pools[0]
        self.assertEqual(pool.type, "overload")
        self.assertIn("type", pool.explicit_fields)
        row = analysis.derived.nat[0]
        self.assertEqual(row.pool_types, ("overload",))
        self.assertEqual(row.translated_addresses, ("198.51.100.10",))
        self.assertTrue(any("port-block-allocation" in issue for issue in row.issues))



SOURCE = '''config vdom
edit blue
config firewall central-snat-map
    edit 20
        set srcintf "lan"
        set dstintf "wan"
        set orig-addr "missing-address"
        set dst-addr "all"
        set nat-ippool "missing-pool"
        set protocol 6
        set orig-port 1000-2000
        set nat-port 3000-4000
        set port-preserve disable
        set nat enable
        set status enable
        set type ipv4
        set future-option retained
    next
    edit 3
        set status disable
        set nat disable
        set type ipv4
    next
    edit 20
        append srcintf "dmz"
        unset nat-port
    next
    edit 0
        set status disable
    next
    edit 0
        set status disable
    next
end
config firewall policy
    edit 9
        set nat enable
        set fixedport enable
        set port-preserve enable
    next
end
next
end
'''


def test_central_nat_preserves_scope_order_edits_absence_and_unknown_evidence():
    analysis = FortiGateSourceReporter().analyze_source(SOURCE)
    config = analysis.extracted.config
    assert [row.policy_id for row in config.nat.central_snat_rules] == [20, 3, 0, 0]
    rule = config.nat.central_snat_rules[0]
    assert rule.vdom == "blue" and rule.srcintf == ["lan", "dmz"]
    assert rule.orig_port == "1000-2000" and rule.nat_port is None
    assert "nat_port" not in rule.explicit_fields
    assert rule.port_preserve == "disable" and rule.raw_extra["future-option"] == "retained"
    assert config.nat.central_snat_rules[1].srcintf is None
    assert analysis.derived.central_nat[0].translation_type == "ip_pool"
    assert analysis.derived.central_nat[1].translation_type == "no_nat"
    assert analysis.derived.central_nat[2].issues
    assert any(row.source_kind == "central_snat" and row.reference == "missing-pool"
               for row in analysis.derived.broken_references)
    assert config.firewall.firewall_policies[0].fixedport == "enable"
    assert analysis.derived.nat[0].fixedport == "enable"
    assert analysis.derived.nat[0].port_preserve == "enable"
    assert sum(row.source_path == "firewall central-snat-map"
               for row in analysis.extracted.source_objects) == 5
    preview = FortiGateSourceReporter().build_preview(analysis)
    assert preview["sections"]["central_snat"][0]["port_preserve"] == "disable"


def test_interface_snat_report_candidates_do_not_change_deterministic_translation():
    config = FortiGateConfig(
        network={
            "interfaces": [
                FGInterface(name="wan-static", ip="192.0.2.2/24"),
                FGInterface(name="wan-pppoe", mode="pppoe"),
                FGInterface(name="wan-dhcp", mode="dhcp"),
                FGInterface(name="lan-no-ip"),
            ],
            "sdwan_settings": [FGSDWANSettings(
                zones=[FGSDWANZone(name="virtual-wan-link")],
                members=[
                    FGSDWANMember(seq_num=1, interface="wan-static"),
                    FGSDWANMember(seq_num=2, interface="wan-pppoe"),
                ],
            )],
        },
        firewall={
            "firewall_policies": [
                FGFirewallPolicy(policy_id=1, nat="enable", dstintf=["virtual-wan-link"]),
                FGFirewallPolicy(policy_id=2, nat="enable", dstintf=["wan-dhcp", "lan-no-ip"]),
                FGFirewallPolicy(policy_id=3, nat="enable", dstintf=["missing"]),
            ],
        },
    )
    before = config.model_dump()
    first, second, third = transform_nat(config)
    assert first.translated_addresses == ()
    assert first.source_address_display == "wan-static: 192.0.2.2; wan-pppoe: ISP-assigned (PPPoE)"
    assert second.translated_addresses == ()
    assert second.source_address_display == "wan-dhcp: Dynamic (DHCP); lan-no-ip: No configured IPv4"
    assert third.source_address_display == "missing: Unresolved"
    assert config.model_dump() == before

def test_snat_inactive_mode_and_invalid_addresses():
    from fwmigrate.vendors.fortigate.model.system.settings import FGSystemSettings

    config = FortiGateConfig(
        system={
            "system_settings": [FGSystemSettings(vdom="root", central_nat="enable", ngfw_mode="profile-based")],
        },
        network={
            "interfaces": [FGInterface(name="wan", ip="0.0.0.0/0"), FGInterface(name="v6", ip="2001:db8::1/64")],
        },
        firewall={
            "firewall_policies": [
                FGFirewallPolicy(policy_id=1, nat="enable", dstintf=["wan"], ippool="disable", poolname=["retained"]),
                FGFirewallPolicy(policy_id=2, nat="enable", dstintf=["v6"]),
            ],
        },
    )
    before = config.model_dump()
    first, second = transform_nat(config)
    assert first.translation_type == "interface_address"
    assert first.translated_addresses == second.translated_addresses == ()
    assert first.applicability == second.applicability == "Inactive: central NAT mode"
    assert "Unassigned" in first.source_address_display
    assert any("ippool is disabled" in issue for issue in first.issues)
    assert config.model_dump() == before

def test_vip_consumer_report_is_scoped_and_group_aware():
    from fwmigrate.vendors.fortigate.model.nat.vip import FGVIP, FGVIPGroup
    from tests.support.fortigate import build_reference_index
    from tests.support.fortigate import vip_policy_references

    config = FortiGateConfig(
        nat={
            "vips": [FGVIP(name="pub", vdom="root"), FGVIP(name="pub", vdom="other")],
            "vip_groups": [FGVIPGroup(name="group", members=["pub", "group"], vdom="root")],
        },
        firewall={
            "firewall_policies": [FGFirewallPolicy(policy_id=9, dstaddr=["group"], vdom="root"),
                      FGFirewallPolicy(policy_id=2, dstaddr=["pub"], vdom="other")],
        },
    )
    assert vip_policy_references(config, build_reference_index(config)) == {
        ("root", "ipv4", "pub"): (9,), ("other", "ipv4", "pub"): (2,),
    }


def test_nat_mode_defaults_are_scoped_and_preserve_explicit_evidence():
    from fwmigrate.vendors.fortigate.extraction.source_metadata import FortiGateSourceMetadata
    from fwmigrate.vendors.fortigate.extraction.result import ExtractionResult
    from fwmigrate.vendors.fortigate.model.system.settings import FGSystemSettings
    from fwmigrate.vendors.fortigate.transform.effective_values import derive_effective_values
    from fwmigrate.vendors.fortigate.transform.nat import nat_modes

    config = FortiGateConfig(system={"system_settings": [
        FGSystemSettings(vdom="root"),
        FGSystemSettings(vdom="central", central_nat="enable"),
        FGSystemSettings(vdom="policy-based", ngfw_mode="policy-based", central_nat="disable"),
        FGSystemSettings(vdom="profile", ngfw_mode="profile-based"),
        FGSystemSettings(vdom="explicit", ngfw_mode="profile-based", central_nat="disable"),
        FGSystemSettings(vdom="ambiguous"),
        FGSystemSettings(vdom="ambiguous"),
        FGSystemSettings(vdom="invalid", ngfw_mode="unknown"),
    ]},
        firewall={"firewall_policies": [FGFirewallPolicy(vdom="absent", policy_id=1, nat="enable")]})
    original = config.model_dump()
    identities = ExtractionResult(config).model_identity_index
    explicit = {"central": "Central NAT", "policy-based": "Central NAT", "explicit": "Policy NAT"}
    assert nat_modes(config) == explicit
    for version in ("7.2.13", "7.4.6"):
        values = derive_effective_values(config, FortiGateSourceMetadata(fortios_version=version), source_identities=identities)
        assert nat_modes(config, values) == {**explicit, "root": "Policy NAT", "profile": "Policy NAT"}
        assert all(item.origin == "FORTIOS_DEFAULT" and item.reference for item in values)
    for version in (None, "99.0.0"):
        values = derive_effective_values(config, FortiGateSourceMetadata(fortios_version=version), source_identities=identities)
        assert nat_modes(config, values) == explicit
    assert config.model_dump() == original


def test_nat_reuses_one_sdwan_index_per_settings(monkeypatch):
    import importlib
    from tests.support.fortigate import build_derived_views

    nat_module = importlib.import_module("fwmigrate.vendors.fortigate.transform.nat")
    nat_translation = importlib.import_module("fwmigrate.vendors.fortigate.transform.nat.translation")
    sdwan = FGSDWANSettings(
        vdom="root",
        zones=[FGSDWANZone(name="wan-zone")],
        members=[FGSDWANMember(seq_num=i, interface=f"wan{i}", zone="wan-zone") for i in range(1, 17)],
    )
    config = FortiGateConfig(network={"sdwan_settings": [sdwan]})
    context = build_derived_views(config).transformation_context
    original = nat_translation.build_sdwan_settings_index
    calls = []

    def count_index_build(settings):
        calls.append(settings)
        return original(settings)

    monkeypatch.setattr(nat_translation, "build_sdwan_settings_index", count_index_build)
    nat_module.transform_nat(config, context=context)
    assert calls == []
