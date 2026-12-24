"""Phase 0 foundation tests for Cisco ASA -> FortiGate migration."""

from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source
from fwmigrate.conversion.cisco_asa_to_fortigate.models import (
    PlannedItem,
    PlanningStatus,
    TargetAction,
    ValidationStatus,
)
from fwmigrate.conversion.cisco_asa_to_fortigate.options import ASAFGMigrationOptions
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.source_scope import resolve_source_scope
from fwmigrate.conversion.cisco_asa_to_fortigate.planning.naming import DeterministicNamingRegistry
from fwmigrate.conversion.cisco_asa_to_fortigate.target.capabilities import (
    get_capability,
    validate_name_against_capability,
)
from fwmigrate.conversion.cisco_asa_to_fortigate.target.requirements import verify_target_requirements
from fwmigrate.conversion.cisco_asa_to_fortigate.target.snapshot import build_target_snapshot
from fwmigrate.conversion.cisco_asa_to_fortigate.target.reference_index import TargetReferenceIndex
from fwmigrate.conversion.cisco_asa_to_fortigate.target.comparison import compare_items_with_target
from fwmigrate.conversion.cisco_asa_to_fortigate.semantics.address_space import AddressSpace, TriState
from fwmigrate.conversion.cisco_asa_to_fortigate.semantics.traffic_match import PortRange, TrafficMatch
from fwmigrate.conversion.cisco_asa_to_fortigate.design.dependencies import (
    propagate_dependency_blocks,
    topological_order_items,
)


def test_source_context_isolation_single_and_multi():
    multi_cfg = """
admin-context admin
context ctx-a
  allocate-interface GigabitEthernet0/0
  config-url disk0:/ctx-a.cfg
context ctx-b
  allocate-interface GigabitEthernet0/1
  config-url disk0:/ctx-b.cfg
changeto context ctx-a
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
object network OBJ_A
  host 10.1.0.10
changeto context ctx-b
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 192.0.2.1 255.255.255.0
object network OBJ_B
  host 192.0.2.10
"""
    analysis = extract_cisco_asa_source(multi_cfg)

    # Missing source_context must block
    scoped_none, scope_none, decs_none = resolve_source_scope(
        analysis.config, analysis.derived, ASAFGMigrationOptions()
    )
    assert scoped_none is None
    assert scope_none.blocked is True
    assert any(d.code == "SOURCE_CONTEXT_REQUIRED" for d in decs_none)

    # Selecting ctx-a keeps only ctx-a objects and interfaces
    scoped_a, scope_a, decs_a = resolve_source_scope(
        analysis.config, analysis.derived, ASAFGMigrationOptions(source_context="ctx-a")
    )
    assert scoped_a is not None
    assert scope_a.blocked is False
    assert [o.name for o in scoped_a.network_objects] == ["OBJ_A"]
    assert [i.nameif for i in scoped_a.interfaces] == ["inside"]
    assert not any(d.severity == "blocker" for d in decs_a)


def test_transparent_mode_blocked_fail_closed():
    cfg = """
firewall transparent
interface GigabitEthernet0/0
  bridge-group 1
  nameif inside
  security-level 100
"""
    analysis = extract_cisco_asa_source(cfg)
    _, scope, decs = resolve_source_scope(analysis.config, analysis.derived, ASAFGMigrationOptions())
    assert scope.firewall_mode == "transparent"
    assert scope.blocked is True
    assert any(d.code == "UNSUPPORTED_SOURCE_FEATURE" for d in decs)


def test_per_object_capabilities_and_naming_collisions():
    assert get_capability("interface").max_name_length == 15
    assert get_capability("address").max_name_length == 79
    assert get_capability("schedule_onetime").max_name_length == 31
    ok, _ = validate_name_against_capability("interface", "port1")
    assert ok
    ok_long, _ = validate_name_against_capability("interface", "x" * 16)
    assert not ok_long

    reg = DeterministicNamingRegistry("root", rename_on_conflict=False)
    reg.register_existing_target_object("firewall_address", "WEB_SRV", ("firewall address", (("subnet", ("10.0.0.99", "255.255.255.255")),)))
    a1 = reg.allocate(
        source_context=None,
        source_kind="network_object",
        raw_name="WEB_SRV",
        object_type="address",
        semantic_fingerprint=("firewall address", (("subnet", ("10.0.0.10", "255.255.255.255")),)),
    )
    assert a1.target_conflict is True
    assert any(d.code == "TARGET_NAME_CONFLICT" and not d.resolved for d in reg.decisions)

    # With rename_on_conflict=True, deterministic SHA-256 rename resolves conflict
    reg2 = DeterministicNamingRegistry("root", rename_on_conflict=True)
    reg2.register_existing_target_object("firewall_address", "WEB_SRV", ("firewall address", (("subnet", ("10.0.0.99", "255.255.255.255")),)))
    a2 = reg2.allocate(
        source_context=None,
        source_kind="network_object",
        raw_name="WEB_SRV",
        object_type="address",
        semantic_fingerprint=("firewall address", (("subnet", ("10.0.0.10", "255.255.255.255")),)),
    )
    assert a2.target_conflict is False
    assert a2.target_name.startswith("WEB_SRV_")
    assert len(a2.target_name) <= 79


def test_target_snapshot_comparison_and_interface_in_use():
    snap = build_target_snapshot(
        {
            "version": "7.4.6",
            "vdom_mode": "no-vdom",
            "system_settings": {"root": {"opmode": "nat", "ngfw-mode": "profile-based", "central-nat": "enable"}},
            "present_sections": [("firewall address", "root"), ("system interface", "root")],
            "objects": [
                {
                    "section": "firewall address",
                    "vdom": "root",
                    "name": "SAME_OBJ",
                    "values": {"type": "ipmask", "subnet": "10.1.1.0 255.255.255.0"},
                },
                {
                    "section": "system interface",
                    "vdom": "root",
                    "name": "port2",
                    "values": {"type": "physical", "ip": "0.0.0.0 0.0.0.0", "vdom": "root"},
                },
                {
                    "section": "system zone",
                    "vdom": "root",
                    "name": "LAN_ZONE",
                    "values": {"interface": ["port2"]},
                },
            ],
        }
    )
    req = verify_target_requirements(ASAFGMigrationOptions(), snap)
    assert req.satisfied is True

    idx = TargetReferenceIndex(snap)
    assert idx.interface_usage("port2").is_referenced is True

    items = (
        PlannedItem(
            item_id="addr:SAME_OBJ",
            family="address",
            section="firewall address",
            source_references=("SAME_OBJ",),
            source_context=None,
            target_name="SAME_OBJ",
            target_vdom="root",
            settings=(("type", ("ipmask",)), ("subnet", ("10.1.1.0", "255.255.255.0"))),
        ),
        PlannedItem(
            item_id="iface:port2",
            family="interface",
            section="system interface",
            source_references=("inside",),
            source_context=None,
            target_name="port2",
            target_vdom="root",
            target_action=TargetAction.CONFIGURE,
            settings=(("ip", ("10.1.1.1", "255.255.255.0")),),
        ),
    )
    compared, decs = compare_items_with_target(items, snap, ASAFGMigrationOptions(authorized_configure_interfaces=("port2",)))
    assert compared[0].target_action is TargetAction.REUSE
    assert compared[0].validation_status is ValidationStatus.VERIFIED
    # port2 has ip 0.0.0.0 but is referenced by LAN_ZONE -> must CONFLICT
    assert compared[1].validation_status is ValidationStatus.CONFLICT
    assert any(d.code == "TARGET_INTERFACE_CONFLICT" for d in decs)


def test_missing_snapshot_marks_unverified():
    req = verify_target_requirements(ASAFGMigrationOptions(), None)
    assert req.satisfied is False
    assert req.status == "UNVERIFIED_TARGET_REQUIREMENT"
    item = PlannedItem(
        item_id="addr:H1",
        family="address",
        section="firewall address",
        source_references=("H1",),
        source_context=None,
        target_name="H1",
        target_vdom="root",
    )
    compared, _ = compare_items_with_target((item,), None, ASAFGMigrationOptions())
    assert compared[0].validation_status is ValidationStatus.UNVERIFIED


def test_address_space_and_traffic_match_unknown_semantics():
    a = AddressSpace.from_cidr("10.0.0.0/24")
    b = AddressSpace.from_cidr("10.0.0.128/25")
    assert a.overlaps(b) is TriState.TRUE
    assert b.is_subset_of(a) is TriState.TRUE
    assert a.difference(b).to_cidrs() == ("10.0.0.0/25",)

    unk = AddressSpace.unknown("ipv4", "FQDN")
    assert a.overlaps(unk) is TriState.UNKNOWN
    assert unk.is_subset_of(a) is TriState.UNKNOWN

    t1 = TrafficMatch(
        source_context=None,
        ingress_interfaces=("inside",),
        egress_interfaces=("outside",),
        address_family="ipv4",
        source_space=a,
        destination_space=AddressSpace.any_v4(),
        protocols=(6,),
        destination_ports=(PortRange(80, 80),),
    )
    t2 = TrafficMatch(
        source_context=None,
        ingress_interfaces=("inside",),
        egress_interfaces=("outside",),
        address_family="ipv4",
        source_space=unk,
        destination_space=AddressSpace.any_v4(),
        protocols=(6,),
        destination_ports=(PortRange(80, 80),),
    )
    assert t1.overlaps(t2) is TriState.UNKNOWN


def test_dependency_closure_and_semantic_blocking():
    addr = PlannedItem("addr:A", "address", "firewall address", ("A",), None, "A", "root", validation_status=ValidationStatus.BLOCKED)
    grp = PlannedItem("grp:G", "addrgrp", "firewall addrgrp", ("G",), None, "G", "root", dependencies=("addr:A",))
    deny_rule = PlannedItem("pol:1", "policy", "firewall policy", ("acl#1",), None, "1", "root", planning_status=PlanningStatus.UNSUPPORTED, validation_status=ValidationStatus.BLOCKED)
    permit_rule = PlannedItem("pol:2", "policy", "firewall policy", ("acl#2",), None, "2", "root", semantic_dependencies=("pol:1",))
    ordered = topological_order_items((grp, addr, deny_rule, permit_rule))
    assert ordered[0].item_id == "addr:A"
    propagated = propagate_dependency_blocks(ordered)
    by_id = {x.item_id: x for x in propagated}
    assert by_id["grp:G"].validation_status is ValidationStatus.DEPENDENCY_BLOCKED
    assert by_id["pol:2"].validation_status is ValidationStatus.SEMANTIC_BLOCKED
