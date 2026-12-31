import unittest
from tests.support.fortigate import build_derived_views
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress, FGAddressGroup
from fwmigrate.vendors.fortigate.model.objects.external_resource import FGExternalResource
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.objects.service import FGService
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.common.scope import FGSourceScope
from fwmigrate.vendors.fortigate.model.nat.vip import FGVIP, FGVIPRealServer
from fwmigrate.vendors.fortigate.validation.validator import validate_config

from fwmigrate.vendors.fortigate.model.system.administration import FGAdministrator, FGAdminProfile
from fwmigrate.vendors.fortigate.model.network.dhcp import FGDHCPServer
from fwmigrate.vendors.fortigate.model.routing.static_route import FGStaticRoute
from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANSettings, FGSDWANZone
from fwmigrate.vendors.fortigate.model.objects.service import FGServiceGroup
from fwmigrate.vendors.fortigate.model.nat.vip import FGVIPGroup
from fwmigrate.vendors.fortigate.model.identity.user import FGLocalUser, FGUserGroup, FGUserGroupMatch
from fwmigrate.vendors.fortigate.model.identity.ldap import FGLDAPServer
from fwmigrate.vendors.fortigate.model.identity.saml import FGSAMLServer
from fwmigrate.vendors.fortigate.model.vpn.ipsec import FGIPsecPhase1
from fwmigrate.vendors.fortigate.model.switching.managed_switch import FGManagedSwitch
from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind
from tests.support.fortigate import build_reference_index, collect_broken_references


class ReferenceSemanticsTest(unittest.TestCase):
    def test_managed_switch_aliases_and_sdwan_member_ids_remain_parent_scoped(self):
        config = FortiGateConfig(
            switching={"managed_switches": [
                FGManagedSwitch(switch_id="SW-A", name="shared-alias", sn="SERIAL-A", owner_vdom="root"),
                FGManagedSwitch(switch_id="SW-B", name="shared-alias", sn="SERIAL-B", owner_vdom="root"),
                FGManagedSwitch(switch_id="SW-C", name="shared-alias", sn="SERIAL-C", owner_vdom="branch"),
            ]},
            network={"sdwan_settings": [
                FGSDWANSettings(vdom="root", members=[
                    {"seq_num": 1, "interface": "wan-a"},
                    {"seq_num": 1, "interface": "wan-b"},
                ]),
                FGSDWANSettings(vdom="branch", members=[{"seq_num": 1, "interface": "wan-c"}]),
            ]},
        )
        index = build_reference_index(config)
        root = FGSourceScope(kind="vdom", vdom="root")
        branch = FGSourceScope(kind="vdom", vdom="branch")

        assert index.lookup(ReferenceKind.MANAGED_SWITCH, scope=root, name="shared-alias") == ("Ambiguous", None)
        assert index.lookup(ReferenceKind.MANAGED_SWITCH, scope=branch, name="shared-alias")[0] == "Resolved"
        assert index.lookup(ReferenceKind.MANAGED_SWITCH, scope=root, name="SERIAL-A")[0] == "Resolved"
        assert index.lookup(ReferenceKind.SDWAN_MEMBER, scope=root, name="1") == ("Ambiguous", None)
        assert index.lookup(ReferenceKind.SDWAN_MEMBER, scope=branch, name="1")[0] == "Resolved"

    def test_administrator_remote_groups_are_scoped_and_report_matches(self):
        config = FortiGateConfig(
            system={
                "administrators": [
                    FGAdministrator(name="local"),
                    FGAdministrator(name="scoped", cli_vdom="root", remote_group="ops"),
                    FGAdministrator(name="no-ldap", cli_vdom="root", remote_group="local-only"),
                    FGAdministrator(name="missing", cli_vdom="root", remote_group="absent"),
                    FGAdministrator(name="global-assigned", cli_vdom=None, vdoms=["root"], remote_group="ops"),
                    FGAdministrator(name="global-ambiguous", cli_vdom=None, vdoms=["root", "branch"], remote_group="ops"),
                    FGAdministrator(name="outside", cli_vdom=None, vdoms=["root"], remote_group="branch-only"),
                    FGAdministrator(name="scope-unknown", cli_vdom=None, vdoms=[], remote_group="ops"),
                ],
            },
            identity={
                "user_groups": [
                    FGUserGroup(name="ops", vdom="root", matches=[
                        FGUserGroupMatch(server_name="directory", group_name="CN=Ops"),
                        FGUserGroupMatch(server_name="radius", group_name="engineering"),
                        FGUserGroupMatch(server_name="directory", group_name="CN=Admins"),
                    ]),
                    FGUserGroup(name="local-only", vdom="root"),
                    FGUserGroup(name="ops", vdom="branch"),
                    FGUserGroup(name="branch-only", vdom="branch"),
                ],
                "ldap_servers": [FGLDAPServer(name="directory", vdom="root"), FGLDAPServer(name="directory", vdom="branch")],
            },
        )
        derived = build_derived_views(config)
        resolutions = derived.administrator_remote_groups

        self.assertEqual("not_configured", resolutions[("root", "local")].status)
        self.assertEqual("resolved", resolutions[("root", "scoped")].status)
        self.assertEqual("resolved", resolutions[("root", "no-ldap")].status)
        self.assertEqual((), resolutions[("root", "no-ldap")].ldap_matches)
        self.assertEqual(("ops", "root"), (resolutions[("root", "scoped")].resolved_name, resolutions[("root", "scoped")].resolved_vdom))
        self.assertEqual([("directory", "CN=Ops"), ("directory", "CN=Admins")], [
            (match.server_name, match.group_name) for match in resolutions[("root", "scoped")].ldap_matches
        ])
        self.assertEqual([True, False, True], [match.is_ldap for match in resolutions[("root", "scoped")].matches])
        self.assertEqual("missing", resolutions[("root", "missing")].status)
        self.assertEqual("resolved", resolutions[("global", "global-assigned")].status)
        self.assertEqual("root", resolutions[("global", "global-assigned")].resolved_vdom)
        self.assertEqual("ambiguous", resolutions[("global", "global-ambiguous")].status)
        self.assertEqual("missing", resolutions[("global", "outside")].status)
        self.assertEqual("scope_unverified", resolutions[("global", "scope-unknown")].status)

        validation = validate_config(config, derived=derived)
        missing = [issue for issue in validation.issues if issue.domain == "administrator" and issue.field == "remote_group"]
        self.assertEqual({"missing", "outside"}, {issue.object_name for issue in missing})
        self.assertTrue(all("Missing from source" in issue.message for issue in missing))

    def test_policy_users_and_groups_resolve_within_vdom(self):
        config = FortiGateConfig(
            identity={
                "local_users": [FGLocalUser(name="alice", vdom="root")],
                "user_groups": [FGUserGroup(name="staff", vdom="root")],
            },
            firewall={
                "firewall_policies": [
                    FGFirewallPolicy(policy_id=1, users=["alice"], groups=["staff"]),
                    FGFirewallPolicy(policy_id=2, users=["missing-user"], groups=["missing-group"]),
                    FGFirewallPolicy(policy_id=3, vdom="blue", users=["alice"], groups=["staff"]),
                    FGFirewallPolicy(policy_id=4),
                ],
            },
        )
        broken = collect_broken_references(config)
        self.assertEqual({
            ("root", "2", "users", "missing-user"),
            ("root", "2", "groups", "missing-group"),
            ("blue", "3", "users", "alice"),
            ("blue", "3", "groups", "staff"),
        }, {(item.source_vdom, item.source_name, item.source_field, item.reference) for item in broken})

    def test_duplicate_interfaces_are_reported_without_merging(self):
        first = FGInterface(name="INFUAT-BIBDUAT", raw_extra={"snmp-index": 34})
        second = FGInterface(name="INFUAT-BIBDUAT", raw_extra={"snmp-index": 11})
        config = FortiGateConfig(network={"interfaces": [first, second]})

        derived = build_derived_views(config)
        result = validate_config(config, derived=derived)
        duplicates = [issue for issue in result.issues if issue.domain == "interface"]

        self.assertEqual(1, len(duplicates))
        self.assertEqual("error", duplicates[0].severity.value)
        self.assertIn("source identity is ambiguous", duplicates[0].message)
        self.assertEqual(2, len(config.network.interfaces))
        self.assertIsNone(derived.references.get(ReferenceKind.INTERFACE, vdom="root", name=first.name))

    def test_same_name_different_object_types_is_not_duplicate(self):
        config = FortiGateConfig(
            network={"interfaces": [FGInterface(name="VPN1")]},
            vpn={"ipsec_phase1": [FGIPsecPhase1(name="VPN1")]},
        )

        self.assertFalse(tuple(build_reference_index(config).iter_duplicates()))

    def test_ipv4_and_ipv6_namespaces_are_independent(self):
        config = FortiGateConfig(
            objects={
                "addresses": [
                    FGAddress(name="all"),
                    FGAddress(name="dup"),
                    FGAddress(name="dup"),
                    FGAddress(name="all", address_family="ipv6"),
                    FGAddress(name="dup", address_family="ipv6"),
                    FGAddress(name="dup", address_family="ipv6"),
                ],
                "address_groups": [
                    FGAddressGroup(name="shared"),
                    FGAddressGroup(name="shared", address_family="ipv6"),
                ],
            },
        )
        index = build_reference_index(config)

        self.assertIsNotNone(index.get(ReferenceKind.ADDRESS, vdom="root", name="all"))
        self.assertIsNotNone(index.get(ReferenceKind.ADDRESS6, vdom="root", name="all"))
        duplicates = tuple(index.iter_duplicates())
        self.assertEqual(1, sum(item.kind == ReferenceKind.ADDRESS for item in duplicates))
        self.assertEqual(1, sum(item.kind == ReferenceKind.ADDRESS6 for item in duplicates))
        self.assertFalse(any(item.name == "shared" for item in duplicates))

    def test_policy_address_references_use_the_matching_family(self):
        config = FortiGateConfig(
            objects={
                "addresses": [
                    FGAddress(name="v4"),
                    FGAddress(name="v6", address_family="ipv6"),
                ],
            },
            firewall={
                "firewall_policies": [
                    FGFirewallPolicy(
                        policy_id=1,
                        srcaddr=["v4"],
                        srcaddr6=["v6"],
                    ),
                    FGFirewallPolicy(
                        policy_id=2,
                        srcaddr=["v6"],
                        srcaddr6=["v4"],
                    ),
                ],
            },
        )

        broken = collect_broken_references(config)
        self.assertEqual({"srcaddr", "srcaddr6"}, {item.source_field for item in broken})
        self.assertEqual({"v6", "v4"}, {item.reference for item in broken})

    def test_route_based_phase1_is_valid_for_policy_interfaces_only(self):
        config = FortiGateConfig(
            network={"interfaces": [FGInterface(name="wan1")]},
            vpn={"ipsec_phase1": [FGIPsecPhase1(name="Euronet-P1", interface="wan1")]},
            firewall={
                "firewall_policies": [FGFirewallPolicy(policy_id=1, srcintf=["Euronet-P1"], dstintf=["Euronet-P1"])],
            },
        )

        self.assertFalse(collect_broken_references(config))

    def test_phase1_attachment_still_requires_a_physical_interface(self):
        config = FortiGateConfig(
            vpn={"ipsec_phase1": [FGIPsecPhase1(name="VPN1", interface="missing-wan")]},
        )

        broken = collect_broken_references(config)
        self.assertEqual("interface", broken[0].source_field)
        self.assertEqual("missing-wan", broken[0].reference)

    def test_predefined_address_references_remain_family_aware(self):
        config = FortiGateConfig(
            firewall={
                "firewall_policies": [FGFirewallPolicy(policy_id=1, srcaddr=["all"], srcaddr6=["all6"])],
            },
        )

        self.assertFalse(collect_broken_references(config))

    def test_admin_profiles_are_indexed_and_accprofile_is_validated(self):
        config = FortiGateConfig(
            system={
                "administrators": [
                    FGAdministrator(name="admin", accprofile="missing"),
                    FGAdministrator(name="operator", accprofile="read_only"),
                    FGAdministrator(name="super", accprofile="super_admin"),
                    FGAdministrator(name="readonly", accprofile="super_admin_readonly"),
                ],
                "admin_profiles": [FGAdminProfile(name="read_only")],
            },
        )
        broken = collect_broken_references(config)
        self.assertEqual([("administrator", "accprofile", "missing")], [
            (item.source_kind, item.source_field, item.reference) for item in broken
        ])
        duplicates = build_reference_index(FortiGateConfig(system={"admin_profiles": [
            FGAdminProfile(name="duplicate"), FGAdminProfile(name="duplicate")
        ]})).iter_duplicates()
        self.assertEqual([ReferenceKind.ADMIN_PROFILE], [item.kind for item in duplicates])

    def test_builtin_ips_sensors_resolve_implicitly(self):
        config = FortiGateConfig(
            firewall={
                "firewall_policies": [
                    FGFirewallPolicy(policy_id=1, ips_sensor="g-default"),
                    FGFirewallPolicy(policy_id=2, ips_sensor="default"),
                    FGFirewallPolicy(policy_id=3, ips_sensor="missing-sensor"),
                ],
            },
        )
        broken = collect_broken_references(config)
        self.assertEqual([("policy", "ips_sensor", "missing-sensor")], [
            (item.source_kind, item.source_field, item.reference) for item in broken
        ])

    def test_user_group_matches_resolve_saml_servers(self):
        config = FortiGateConfig(
            identity={
                "saml_servers": [FGSAMLServer(name="Azure")],
                "user_groups": [
                    FGUserGroup(name="Azure_All_User", matches=[
                        FGUserGroupMatch(server_name="Azure", group_name="group-guid"),
                        FGUserGroupMatch(server_name="missing-saml", group_name="other-guid"),
                    ]),
                ],
            },
        )
        broken = collect_broken_references(config)
        self.assertEqual([("user_group", "matches.server_name", "missing-saml")], [
            (item.source_kind, item.source_field, item.reference) for item in broken
        ])

    def test_route_and_dhcp_bindings_validate_only_typed_references(self):
        config = FortiGateConfig(
            network={
                "interfaces": [FGInterface(name="wan1")],
                "sdwan_settings": [FGSDWANSettings(zones=[FGSDWANZone(name="virtual-wan-link")])],
                "dhcp_servers": [
                    FGDHCPServer(id=1, interface="missing-interface"),
                    FGDHCPServer(id=2, interface="wan1"),
                ],
            },
            vpn={"ipsec_phase1": [FGIPsecPhase1(name="tunnel1")]},
            objects={
                "addresses": [FGAddress(name="address1")],
                "address_groups": [FGAddressGroup(name="group1")],
            },
            routing={
                "static_routes": [
                    FGStaticRoute(seq_num=1, dst="192.0.2.0/24", dstaddr="missing-address", device="missing-device", sdwan_zone=["missing-zone"]),
                    FGStaticRoute(seq_num=2, dstaddr="address1", device="tunnel1", sdwan_zone=["virtual-wan-link"]),
                    FGStaticRoute(seq_num=3, address_family="ipv6", dstaddr="missing-v6", device="wan1"),
                ],
            },
        )
        broken = collect_broken_references(config)
        found = {(item.source_kind, item.source_field, item.reference): item for item in broken}
        self.assertEqual({
            ("static_route", "dstaddr", "missing-address"),
            ("static_route", "device", "missing-device"),
            ("static_route", "sdwan_zone", "missing-zone"),
            ("static_route6", "dstaddr", "missing-v6"),
            ("dhcp_server", "interface", "missing-interface"),
        }, set(found))
        self.assertEqual(
            (ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP),
            found[("static_route", "dstaddr", "missing-address")].expected_kinds,
        )
        self.assertEqual(
            (ReferenceKind.INTERFACE, ReferenceKind.IPSEC_PHASE1),
            found[("static_route", "device", "missing-device")].expected_kinds,
        )
        self.assertEqual((ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6),
            found[("static_route6", "dstaddr", "missing-v6")].expected_kinds)

    def test_vip_references_and_group_interface_are_checked(self):
        config = FortiGateConfig(
            network={"interfaces": [FGInterface(name="wan1")]},
            objects={
                "addresses": [FGAddress(name="public"), FGAddress(name="backend")],
                "services": [FGService(name="https")],
                "service_groups": [FGServiceGroup(name="web")],
            },
            nat={
                "vips": [
                    FGVIP(name="good", extintf="wan1", extaddr=["public"], mapped_addr="backend", service=["web"], realservers=[FGVIPRealServer(id=1, address="backend")]),
                    FGVIP(name="bad", extintf="missing-interface", extaddr=["missing-external"], mapped_addr="missing-mapped", service=["missing-service"], realservers=[FGVIPRealServer(id=7, address="missing-backend")]),
                ],
                "vip_groups": [
                    FGVIPGroup(name="good-group", interface="wan1"),
                    FGVIPGroup(name="bad-group", interface="missing-group-interface"),
                ],
            },
        )
        broken = collect_broken_references(config)
        self.assertEqual({
            ("vip", "bad", "extintf", "missing-interface"),
            ("vip", "bad", "extaddr", "missing-external"),
            ("vip", "bad", "mapped_addr", "missing-mapped"),
            ("vip", "bad", "service", "missing-service"),
            ("vip", "bad", "realservers[7].address", "missing-backend"),
            ("vip_group", "bad-group", "interface", "missing-group-interface"),
        }, {(item.source_kind, item.source_name, item.source_field, item.reference) for item in broken})
        self.assertEqual((ReferenceKind.ADDRESS,), next(
            item.expected_kinds for item in broken if item.source_field == "extaddr"
        ))


if __name__ == "__main__":
    unittest.main()



class Phase2SemanticTest(unittest.TestCase):








    def test_broken_references_are_derived_once(self):
        derived = build_derived_views(
            FortiGateConfig(
                firewall={"firewall_policies": [FGFirewallPolicy(policy_id=2, srcaddr=["missing"])]}
            )
        )

        self.assertEqual(len(derived.broken_references), 1)
        self.assertEqual(derived.broken_references[0].reference, "missing")
    def test_external_address_resolves_policy_addresses(self):
        config = FortiGateConfig(
            objects={
                "external_resources": [
                    FGExternalResource(name="torip", type="address")
                ],
            },
            firewall={
                "firewall_policies": [
                    FGFirewallPolicy(
                        policy_id=1470,
                        name="in168blacklist",
                        srcaddr=["torip"],
                        dstaddr=["torip"],
                    )
                ],
            },
        )

        derived = build_derived_views(config)
        validation = validate_config(config, derived=derived)

        self.assertFalse(derived.broken_references)
        self.assertFalse(
            any(issue.field in {"srcaddr", "dstaddr"} for issue in validation.issues)
        )
    def test_non_address_external_resource_does_not_resolve(self):
        derived = build_derived_views(
            FortiGateConfig(
                objects={
                    "external_resources": [
                        FGExternalResource(name="torip", type="domain")
                    ],
                },
                firewall={"firewall_policies": [FGFirewallPolicy(srcaddr=["torip"])]},
            )
        )

        self.assertEqual(
            [broken.reference for broken in derived.broken_references],
            ["torip"],
        )
    def test_external_address_reference_is_vdom_scoped(self):
        derived = build_derived_views(
            FortiGateConfig(
                objects={
                    "external_resources": [
                        FGExternalResource(name="torip", type="address", vdom="vdom-a")
                    ],
                },
                firewall={"firewall_policies": [FGFirewallPolicy(vdom="root", srcaddr=["torip"])]},
            )
        )

        self.assertEqual(
            [broken.reference for broken in derived.broken_references],
            ["torip"],
        )

    def test_scoped_isdb_resolves_without_root_fallback(self):
        from fwmigrate.vendors.fortigate.model.objects.internet_service import FGInternetServiceName
        from fwmigrate.vendors.fortigate.relationships.references.internet_service import resolve_internet_service_name

        config = FortiGateConfig(
            objects={
                "internet_service_names": [
                    FGInternetServiceName(name="Tor-Exit.Node", internet_service_id=2818243, vdom="RWG_DMZ"),
                ],
            },
            firewall={
                "firewall_policies": [
                    FGFirewallPolicy(
                        policy_id=1,
                        vdom="RWG_DMZ",
                        service=["ANY"],
                        internet_service_name=["Tor-Exit.Node", "Missing-ISDB"],
                    ),
                ],
            },
        )
        index = build_reference_index(config)
        self.assertEqual(
            resolve_internet_service_name(index, vdom="RWG_DMZ", name="Tor-Exit.Node")[0],
            "Resolved",
        )
        broken = collect_broken_references(config)
        self.assertEqual(
            [("policy", "internet_service_name", "Missing-ISDB")],
            [(item.source_kind, item.source_field, item.reference) for item in broken],
        )

    def test_multi_vdom_ssh_setting_has_no_model_gap(self):
        from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

        source = """config vdom
edit root
config firewall ssh setting
    set caname "Fortinet_SSH_CA"
end
next
edit dmz
config firewall ssh setting
    set caname "Fortinet_SSH_CA"
end
next
end
"""
        analysis = FortiGateSourceReporter().analyze_source(source)
        statuses, _ = analysis.source_coverage
        self.assertNotIn("MODEL_GAP", statuses)
        self.assertEqual([s.vdom for s in analysis.extracted.config.certificates.ssh_settings], ["root", "dmz"])

    def test_virtual_wan_link_extracts_and_resolves_policy_interface(self):
        from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

        source = """config system interface
    edit "wan1"
        set ip 192.0.2.1 255.255.255.0
    next
end
config system virtual-wan-link
    set status enable
    set load-balance-mode weight-based
    config members
        edit 1
            set interface "wan1"
            set gateway 192.0.2.254
        next
    end
    config health-check
        edit "ping-check"
            set server "1.1.1.1"
            set password ENC secret123
            set members 1
            config sla
                edit 1
                    set latency-threshold 100
                next
            end
        next
    end
    config service
        edit 1
            set name "internet"
            set health-check "ping-check"
            set priority-members 1
        next
    end
end
config firewall policy
    edit 1
        set srcintf "wan1"
        set dstintf "virtual-wan-link"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
    next
end
"""
        analysis = FortiGateSourceReporter().analyze_source(source)
        self.assertFalse(analysis.derived.broken_references)
        self.assertEqual(len(analysis.extracted.config.network.virtual_wan_links), 1)
        vwl = analysis.extracted.config.network.virtual_wan_links[0]
        self.assertEqual(vwl.status, "enable")
        self.assertEqual(len(vwl.members), 1)
        self.assertTrue(vwl.health_checks[0].password_configured)
        self.assertNotIn("password", vwl.health_checks[0].raw_extra)
        statuses, _ = analysis.source_coverage
        self.assertNotIn("SOURCE_ONLY", statuses)
        self.assertNotIn("MODEL_GAP", statuses)

    def test_internet_service_custom_extracts_entries_and_port_ranges(self):
        from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

        source = """config firewall internet-service-custom
    edit "Custom-App"
        set id 4278190080
        set comment "Custom ISDB"
        config entry
            edit 1
                set addr-mode ipv4
                set protocol 6
                config port-range
                    edit 1
                        set start-port 8443
                        set end-port 8443
                    next
                end
            next
        end
    next
end
"""
        analysis = FortiGateSourceReporter().analyze_source(source)
        self.assertEqual(len(analysis.extracted.config.objects.custom_internet_services), 1)
        custom = analysis.extracted.config.objects.custom_internet_services[0]
        self.assertEqual(custom.name, "Custom-App")
        self.assertEqual(custom.id, 4278190080)
        self.assertEqual(custom.entries[0].protocol, 6)
        self.assertEqual(custom.entries[0].port_ranges[0].start_port, 8443)
        statuses, _ = analysis.source_coverage
        self.assertNotIn("SOURCE_ONLY", statuses)
        self.assertNotIn("MODEL_GAP", statuses)

    def test_promoted_raw_extra_fields_extract_as_typed_attributes(self):
        from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

        source = """config system admin
    edit "ops"
        set accprofile "super_admin_readonly"
        set wildcard enable
        set trusthost1 10.0.0.0 255.255.255.0
    next
end
config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
        set device-identification enable
        set vlanforward disable
        set lldp-transmission enable
    next
end
config firewall policy
    edit 1
        set srcintf "port1"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
        set fsso enable
        set label "DMZ Rules"
        set scan-botnet-connections block
    next
end
"""
        analysis = FortiGateSourceReporter().analyze_source(source)
        admin = analysis.extracted.config.system.administrators[0]
        self.assertEqual(admin.wildcard, "enable")
        self.assertEqual(admin.trusthosts, ["10.0.0.0 255.255.255.0"])
        self.assertNotIn("trusthost1", admin.raw_extra)
        self.assertNotIn("wildcard", admin.raw_extra)

        iface = analysis.extracted.config.network.interfaces[0]
        self.assertEqual(iface.device_identification, "enable")
        self.assertEqual(iface.vlanforward, "disable")
        self.assertEqual(iface.lldp_transmission, "enable")
        self.assertNotIn("device_identification", iface.raw_extra)

        policy = analysis.extracted.config.firewall.firewall_policies[0]
        self.assertEqual(policy.fsso, "enable")
        self.assertEqual(policy.label, "DMZ Rules")
        self.assertEqual(policy.scan_botnet_connections, "block")
        self.assertNotIn("fsso", policy.raw_extra)
        self.assertNotIn("label", policy.raw_extra)

    def test_protocol_options_encrypted_subblocks_extract_as_typed(self):
        from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

        source = """config firewall profile-protocol-options
    edit "default"
        config https
            set ports 443
            set status enable
        end
        config ftps
            set ports 990
        end
        config imaps
            set ports 993
        end
        config pop3s
            set ports 995
        end
        config smtps
            set ports 465
        end
    next
end
"""
        analysis = FortiGateSourceReporter().analyze_source(source)
        self.assertEqual(len(analysis.extracted.config.security.protocol_options_profiles), 1)
        protos = {p.protocol: p for p in analysis.extracted.config.security.protocol_options_profiles[0].protocols}
        self.assertEqual(set(protos), {"https", "ftps", "imaps", "pop3s", "smtps"})
        self.assertEqual(protos["https"].ports, [443])
        statuses, _ = analysis.source_coverage
        self.assertNotIn("SOURCE_ONLY", statuses)
        self.assertNotIn("MODEL_GAP", statuses)

    def test_certificate_local_ca_and_dlp_sensor_filter_and_shaping_profile(self):
        from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

        source = """config certificate local
    edit "Fortinet_SSL"
        set comments "Built-in cert"
        set source factory
        set private-key "-----BEGIN PRIVATE KEY-----secret"
    next
end
config certificate ca
    edit "Corp_CA"
        set source user
    next
end
config dlp sensor
    edit "Legacy-DLP"
        config filter
            edit 1
                set proto smtp http
                set action log-only
            next
        end
    next
end
config firewall traffic-class
    edit 2
        set class-name "High"
    next
end
config firewall shaping-profile
    edit "Outbound_CAP"
        set default-class-id 2
        config shaping-entries
            edit 1
                set class-id 2
                set priority top
                set guaranteed-bandwidth-percentage 90
                set maximum-bandwidth-percentage 95
            next
        end
    next
end
"""
        analysis = FortiGateSourceReporter().analyze_source(source)
        cfg = analysis.extracted.config
        self.assertEqual(len(cfg.certificates.certificates), 2)
        local_cert = next(c for c in cfg.certificates.certificates if c.name == "Fortinet_SSL")
        self.assertEqual(local_cert.store, "local")
        self.assertTrue(local_cert.private_key_configured)
        self.assertNotIn("private_key", local_cert.raw_extra)

        self.assertEqual(len(cfg.security.dlp_dependencies), 1)
        self.assertEqual(cfg.security.dlp_dependencies[0].children[0].source_path, "dlp sensor filter")

        self.assertEqual(len(cfg.network.traffic_classes), 1)
        self.assertEqual(cfg.network.traffic_classes[0].class_name, "High")
        self.assertEqual(len(cfg.network.shaping_profiles), 1)
        self.assertEqual(cfg.network.shaping_profiles[0].shaping_entries[0].priority, "top")

        statuses, _ = analysis.source_coverage
        self.assertNotIn("SOURCE_ONLY", statuses)
        self.assertNotIn("MODEL_GAP", statuses)

    def test_ips_dos_router_access_list_and_dns_database_extract_as_typed(self):
        from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

        source = """config ips DoS
    edit "all_default"
        config anomaly
            edit "tcp_syn_flood"
                set status enable
                set threshold 2000
            next
        end
    next
end
config router access-list
    edit "BGP-Filter"
        set comments "Allow RFC1918"
        config rule
            edit 1
                set action permit
                set prefix 10.0.0.0 255.0.0.0
                set exact-match disable
            next
        end
    next
end
config system dns-database
    edit "corp.local"
        set domain "corp.local"
        set type primary
        config dns-entry
            edit 1
                set status enable
                set type A
                set hostname "fw"
                set ip 10.0.0.1
                set ttl 300
            next
        end
    next
end
"""
        analysis = FortiGateSourceReporter().analyze_source(source)
        cfg = analysis.extracted.config
        self.assertEqual(len(cfg.security.ips_dos_profiles), 1)
        self.assertEqual(cfg.security.ips_dos_profiles[0].anomalies[0].threshold, 2000)

        self.assertEqual(len(cfg.routing.router_access_lists), 1)
        self.assertEqual(cfg.routing.router_access_lists[0].rules[0].action, "permit")

        self.assertEqual(len(cfg.system.dns_databases), 1)
        self.assertEqual(cfg.system.dns_databases[0].dns_entries[0].hostname, "fw")

        statuses, _ = analysis.source_coverage
        self.assertNotIn("SOURCE_ONLY", statuses)
        self.assertNotIn("MODEL_GAP", statuses)
