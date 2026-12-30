from __future__ import annotations
import unittest
from fwmigrate.vendors.fortigate.derived import build_derived_views
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.switching.local_switch import FGVirtualSwitch, FGVirtualSwitchPort
from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANSettings, FGSDWANMember
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.network.zone import FGZone
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.relationships.topology.interfaces import build_interface_topology
from fwmigrate.vendors.fortigate.relationships.references import build_reference_index
from fwmigrate.vendors.fortigate.validation.validator import validate_config

_CONFIG = r'''
config system interface
    edit "port1"
    next
    edit "port2"
    next
    edit "agg1"
        set type aggregate
        set member "port1" "port2"
    next
    edit "vlan100"
        set type vlan
        set interface "agg1"
    next
end
'''

class InterfaceTopologyTest(unittest.TestCase):
    def test_duplicate_interface_members_are_not_resolved_by_first_index_entry(self):
        config = FortiGateConfig(network={"interfaces": [
            FGInterface(name="port1", vdom="root", type="physical"),
            FGInterface(name="port1", vdom="root", type="physical"),
            FGInterface(name="agg1", vdom="root", type="aggregate", members=["port1"]),
            FGInterface(name="vlan100", vdom="root", type="vlan", interface="port1"),
        ]})
        derived = build_derived_views(config)
        entries = {(item.name, index): item for index, item in enumerate(derived.topology.interfaces)}
        aggregate = entries[("agg1", 2)]
        vlan = entries[("vlan100", 3)]
        self.assertEqual((), aggregate.physical_interfaces)
        self.assertTrue(any("member 'port1' was ambiguous" in issue for issue in aggregate.issues))
        self.assertEqual((), vlan.physical_interfaces)
        self.assertTrue(any("Parent interface 'port1' was ambiguous" in issue for issue in vlan.issues))

    def test_duplicate_fortilink_interface_identity_does_not_select_split_definition(self):
        config = FortiGateConfig(network={"interfaces": [
            FGInterface(name="port1", vdom="root", type="physical"),
            FGInterface(name="port2", vdom="root", type="physical"),
            FGInterface(name="fortilink-a", vdom="root", type="aggregate", members=["port1", "port2"],
                        fortilink="enable", fortilink_split_interface="enable"),
            FGInterface(name="fortilink-a", vdom="root", type="aggregate", members=["port1"],
                        fortilink="enable", fortilink_split_interface="enable"),
        ]})
        derived = build_derived_views(config)
        validation = validate_config(config, derived=derived)
        messages = [item.message for item in validation.issues]
        self.assertTrue(any("FG-FORTILINK-INTERFACE-IDENTITY-AMBIGUOUS" in item for item in messages))
        self.assertFalse(any("FG-FORTILINK-SPLIT-MEMBER-COUNT" in item for item in messages))

    def test_hierarchy_memberships_resolve_in_scope_and_preserve_uncertain_edges(self):
        config = FortiGateConfig(
            network={
                "interfaces": [
                    FGInterface(name="agg1", type="aggregate", members=["port1", "conflicted"]),
                    FGInterface(name="port1"),
                    FGInterface(name="users.20", type="vlan", interface="port1"),
                    FGInterface(name="switch1"),
                    FGInterface(name="port3"),
                    FGInterface(name="conflicted", interface="switch1"),
                    FGInterface(name="agg1", vdom="branch"),
                    FGInterface(name="missing-child", interface="absent"),
                    FGInterface(name="duplicate"), FGInterface(name="duplicate"),
                    FGInterface(name="ambiguous-child", interface="duplicate"),
                    FGInterface(name="cycle-a", interface="cycle-b"),
                    FGInterface(name="cycle-b", interface="cycle-a"),
                ],
                "zones": [FGZone(name="inside", vdom="root", members=["port1"])],
                "sdwan_settings": [FGSDWANSettings(vdom="root", members=[FGSDWANMember(interface="port1", zone="wan-zone")])],
            },
            switching={
                "virtual_switches": [FGVirtualSwitch(name="switch1", vdom="root", ports=[FGVirtualSwitchPort(name="port3")])],
            },
        )
        topology = build_interface_topology(config)
        by_key = {(entry.vdom, entry.name): entry for entry in topology.interfaces if entry.name not in {"duplicate"}}
        port1 = by_key[("root", "port1")]
        self.assertEqual(("agg1", 0), (port1.hierarchy_parent, port1.hierarchy_parent_index))
        self.assertEqual(("inside",), port1.security_zones)
        self.assertEqual(("wan-zone",), port1.sdwan_zones)
        self.assertEqual(("port1", 1), (by_key[("root", "users.20")].hierarchy_parent, by_key[("root", "users.20")].hierarchy_parent_index))
        self.assertEqual(("switch1", 3), (by_key[("root", "port3")].hierarchy_parent, by_key[("root", "port3")].hierarchy_parent_index))
        self.assertIsNone(by_key[("root", "conflicted")].hierarchy_parent)
        self.assertTrue(any("multiple topology parents" in issue.lower() for issue in by_key[("root", "conflicted")].issues))
        self.assertIsNone(by_key[("branch", "agg1")].hierarchy_parent)
        self.assertTrue(any("not found" in issue for issue in by_key[("root", "missing-child")].issues))
        self.assertTrue(any("ambiguous" in issue for issue in by_key[("root", "ambiguous-child")].issues))
        self.assertTrue(any("cycle" in issue.lower() for issue in by_key[("root", "cycle-a")].issues + by_key[("root", "cycle-b")].issues))

    def test_repeated_interface_edits_evaluate_as_one_source_object(self):
        extracted = extract_fortigate_config(
            parse_fortigate_config('''config system interface
    edit "INFUAT-BIBDUAT"
        set type tunnel
        set snmp-index 34
        set interface "wan1"
        config secondaryip
            edit 1
                set ip 192.0.2.1 255.255.255.0
                set ha-priority 20
            next
        end
    next
    edit "INFUAT-BIBDUAT"
        set snmp-index 11
        config secondaryip
            edit 1
                set ha-priority 30
            next
        end
    next
end
'''),
        )

        self.assertEqual(len(extracted.config.network.interfaces), 1)
        interface = extracted.config.network.interfaces[0]
        self.assertEqual(interface.name, "INFUAT-BIBDUAT")
        self.assertEqual(interface.type, "tunnel")
        self.assertEqual(interface.interface, "wan1")
        self.assertEqual(interface.raw_extra["snmp-index"], 11)
        self.assertEqual(len(interface.secondary_ips), 1)
        self.assertEqual(interface.secondary_ips[0].ip, "192.0.2.1 255.255.255.0")
        self.assertEqual(interface.secondary_ips[0].ha_priority, 30)

        validation = validate_config(
            extracted.config,
            derived=build_derived_views(extracted.config),
        )
        self.assertFalse(any(
            issue.domain == "interface" and "Multiple explicit objects" in issue.message
            for issue in validation.issues
        ))

    def test_standalone_logical_interfaces_do_not_report_missing_parents(self):
        config = FortiGateConfig(
            network={
                "interfaces": [
                    FGInterface(name="l2t.root", type="tunnel"),
                    FGInterface(name="naf.root", type="tunnel"),
                    FGInterface(name="ssl.root", type="tunnel"),
                    FGInterface(name="loop1", type="loopback"),
                    FGInterface(name="vlan100", type="vlan"),
                    FGInterface(name="agg1", type="aggregate", members=[]),
                ],
            }
        )

        topology = build_derived_views(config).topology
        by_name = {item.name: item for item in topology.interfaces}

        for name in ("l2t.root", "naf.root", "ssl.root", "loop1"):
            self.assertEqual(by_name[name].path, (name,))
            self.assertIsNone(by_name[name].aggregate)
            self.assertEqual(by_name[name].physical_interfaces, ())
            self.assertEqual(by_name[name].issues, ())

        self.assertEqual(
            by_name["vlan100"].issues,
            ("Logical interface has no resolvable physical parent.",),
        )
        self.assertEqual(
            by_name["agg1"].issues,
            ("Aggregate/redundant interface has no configured members.",),
        )
    def test_real_path_populates_interface_aggregate_columns(self):
        extracted = extract_fortigate_config(
            parse_fortigate_config(_CONFIG),
        )
        derived = build_derived_views(extracted.config)
        by_name = {item.name: item for item in derived.topology.interfaces}
        self.assertEqual(by_name["port1"].aggregate, "agg1")
        self.assertEqual(by_name["port2"].aggregate, "agg1")
        self.assertEqual(by_name["agg1"].aggregate, "agg1")
        self.assertEqual(by_name["vlan100"].aggregate, "agg1")
        self.assertEqual(by_name["port1"].path, ("port1",))
        self.assertEqual(by_name["port2"].path, ("port2",))
        self.assertEqual(by_name["vlan100"].path, ("vlan100", "agg1"))
        self.assertEqual(by_name["agg1"].physical_interfaces, ("port1", "port2"))

    def test_physical_resolution_reuses_completed_acyclic_interfaces(self):
        config = FortiGateConfig(
            network={
                "interfaces": [
                    FGInterface(name="port1"),
                    FGInterface(name="agg1", type="aggregate", members=["port1"]),
                    FGInterface(name="vlan100", type="vlan", interface="agg1"),
                    FGInterface(name="vlan200", type="vlan", interface="agg1"),
                ],
            }
        )
        inner = build_reference_index(config)

        class CountingReferences:
            def __init__(self, wrapped):
                self.wrapped = wrapped
                self.get_calls = 0

            def iter_duplicates(self):
                return self.wrapped.iter_duplicates()

            def lookup(self, *args, **kwargs):
                self.get_calls += 1
                return self.wrapped.lookup(*args, **kwargs)

            def get(self, kind, *, vdom, name):
                self.get_calls += 1
                return self.wrapped.get(kind, vdom=vdom, name=name)

        references = CountingReferences(inner)
        topology = build_interface_topology(config, references=references)
        by_name = {item.name: item for item in topology.interfaces}

        self.assertEqual(by_name["vlan100"].physical_interfaces, ("port1",))
        self.assertEqual(by_name["vlan200"].physical_interfaces, ("port1",))
        self.assertEqual(references.get_calls, 5)

    def test_physical_resolution_cache_does_not_hide_cycles(self):
        config = FortiGateConfig(
            network={
                "interfaces": [
                    FGInterface(name="cycle-a", type="vlan", interface="cycle-b"),
                    FGInterface(name="cycle-b", type="vlan", interface="cycle-a"),
                ],
            }
        )

        topology = build_interface_topology(config)
        by_name = {item.name: item for item in topology.interfaces}

        self.assertTrue(any("cycle" in issue.lower() for issue in by_name["cycle-a"].issues))
        self.assertTrue(any("cycle" in issue.lower() for issue in by_name["cycle-b"].issues))

    def test_invalid_membership_is_scoped_and_reviewable(self):
        config = FortiGateConfig(
            network={
                "interfaces": [
                    FGInterface(name="port1", vdom="a"),
                    FGInterface(name="agg1", vdom="a", type="aggregate", members=[]),
                    FGInterface(name="port1", vdom="b"),
                    FGInterface(name="agg1", vdom="b", type="aggregate", members=["port1"]),
                    FGInterface(name="agg2", vdom="b", type="aggregate", members=["port1", "vlan100"]),
                    FGInterface(name="vlan100", vdom="b", type="vlan", interface="agg1"),
                ],
            }
        )
        derived = build_derived_views(config)
        validation = validate_config(config, derived=derived)
        by_key = {(item.vdom, item.name): item for item in derived.topology.interfaces}

        self.assertIsNone(by_key[("a", "port1")].aggregate)
        self.assertIsNone(by_key[("b", "port1")].aggregate)
        self.assertEqual(by_key[("b", "vlan100")].aggregate, "agg1")
        self.assertTrue(by_key[("b", "vlan100")].issues)
        self.assertTrue(by_key[("a", "agg1")].issues)
        self.assertTrue(by_key[("b", "port1")].issues)
        self.assertTrue(
            any(
                issue.domain == "interface_topology"
                and issue.object_name == "agg1"
                for issue in validation.issues
            )
        )
        self.assertTrue(
            any(
                issue.domain == "interface_topology"
                and issue.object_name == "port1"
                for issue in validation.issues
            )
        )

