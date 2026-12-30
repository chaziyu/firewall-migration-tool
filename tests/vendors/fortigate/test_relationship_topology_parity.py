from fwmigrate.vendors.fortigate import derived as derived_module
from fwmigrate.vendors.fortigate.derived import build_derived_views
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.network.sdwan import (
    FGSDWANHealthCheck,
    FGSDWANHealthCheckSLA,
    FGSDWANMember,
    FGSDWANService,
    FGSDWANServiceSLA,
    FGSDWANSettings,
    FGSDWANZone,
)
from fwmigrate.vendors.fortigate.model.switching.managed_switch import (
    FGManagedSwitch,
    FGManagedSwitchPort,
)
from fwmigrate.vendors.fortigate.model.vpn.ipsec import FGIPsecPhase1
from fwmigrate.vendors.fortigate.relationships.topology.sdwan import resolve_sdwan_service_sla
from fwmigrate.vendors.fortigate.reporting.network import sdwan_member_values


def test_shared_topology_indexes_preserve_scoped_parent_and_cycle_evidence(monkeypatch):
    sdwan = FGSDWANSettings(
        vdom="root",
        zones=[
            FGSDWANZone(name="blue"),
            FGSDWANZone(name="blue"),
            FGSDWANZone(name="virtual-wan-link"),
        ],
        members=[
            FGSDWANMember(seq_num=1, interface="vpn1", zone="blue"),
            FGSDWANMember(seq_num=1, interface="duplicate", zone="blue"),
        ],
        health_checks=[
            FGSDWANHealthCheck(
                name="probe-a",
                sla=[FGSDWANHealthCheckSLA(id=7, latency_threshold=35)],
            ),
            FGSDWANHealthCheck(
                name="probe-b",
                sla=[FGSDWANHealthCheckSLA(id=7, latency_threshold=80)],
            ),
        ],
        services=[
            FGSDWANService(
                id=4,
                priority_members=[1],
                sla=[FGSDWANServiceSLA(health_check="probe-a", id=7)],
            )
        ],
    )
    config = FortiGateConfig(
        network={
            "interfaces": [
                FGInterface(name="wan1", vdom="root", type="physical"),
                FGInterface(name="wan1", vdom="branch", type="physical"),
                FGInterface(name="port1", vdom="root", type="physical"),
                FGInterface(name="port2", vdom="root", type="physical"),
                FGInterface(
                    name="agg1", vdom="root", type="aggregate", members=["port1", "port2"],
                    fortilink="enable",
                ),
                FGInterface(name="vlan100", vdom="root", type="vlan", interface="agg1", vlanid=100),
                FGInterface(name="duplicate", vdom="root", type="physical"),
                FGInterface(name="duplicate", vdom="root", type="physical"),
                FGInterface(name="cycle-a", vdom="root", type="vlan", interface="cycle-b"),
                FGInterface(name="cycle-b", vdom="root", type="vlan", interface="cycle-a"),
            ],
            "sdwan_settings": [sdwan],
        },
        switching={
            "managed_switches": [
                FGManagedSwitch(
                    switch_id="A", owner_vdom="root", vdom="root", name="switch-a",
                    ports=[
                        FGManagedSwitchPort(
                            port_name="access", vlan="vlan100",
                        ),
                        FGManagedSwitchPort(
                            port_name="uplink", type="trunk", mclag="enable",
                            isl_peer_device_name="switch-b", isl_peer_port_name="uplink",
                        ),
                    ],
                ),
                FGManagedSwitch(
                    switch_id="B", owner_vdom="root", vdom="root", name="switch-b",
                    ports=[FGManagedSwitchPort(port_name="uplink", type="trunk", mclag="enable")],
                ),
            ],
        },
        vpn={
            "ipsec_phase1": [FGIPsecPhase1(name="vpn1", vdom="root", interface="vlan100")],
        },
    )

    built_contexts = []
    interface_contexts = []
    managed_contexts = []
    original_context_builder = derived_module.build_topology_context
    original_interface_builder = derived_module.build_interface_topology
    original_managed_builder = derived_module.build_managed_switch_topology

    def build_context(source):
        result = original_context_builder(source)
        built_contexts.append(result)
        return result

    def build_interfaces(*args, **kwargs):
        interface_contexts.append(kwargs.get("topology_context"))
        return original_interface_builder(*args, **kwargs)

    def build_managed(*args, **kwargs):
        managed_contexts.append(kwargs.get("topology_context"))
        return original_managed_builder(*args, **kwargs)

    monkeypatch.setattr(derived_module, "build_topology_context", build_context)
    monkeypatch.setattr(derived_module, "build_interface_topology", build_interfaces)
    monkeypatch.setattr(derived_module, "build_managed_switch_topology", build_managed)

    derived = build_derived_views(config)
    topology_context = derived.topology_context
    assert topology_context is not None
    assert built_contexts == [topology_context]
    assert interface_contexts == [topology_context]
    assert managed_contexts == [topology_context]
    assert topology_context.interfaces_by_scope_name[("root", "wan1")] == (config.network.interfaces[0],)
    assert topology_context.interfaces_by_scope_name[("branch", "wan1")] == (config.network.interfaces[1],)
    assert len(topology_context.interfaces_by_scope_name[("root", "duplicate")]) == 2
    assert topology_context.interface_indexes_by_scope_name[("root", "wan1")] == (0,)
    assert topology_context.sdwan_index(sdwan) is topology_context.sdwan_index(sdwan)
    assert len(topology_context.sdwan_index(sdwan).members_by_id[1]) == 2

    member_values = sdwan_member_values(
        config,
        derived.topology,
        sdwan,
        sdwan.members[0],
        topology_context=topology_context,
    )
    assert member_values["zone_resolution"] == "Ambiguous"
    assert member_values["interface_resolution"] == "Resolved"
    assert member_values["link_type"] == "IPsec"
    assert member_values["vpn_underlay"] == "vlan100"
    assert member_values["physical_interfaces"] == ["port1", "port2"]

    ambiguous_member = sdwan_member_values(
        config,
        derived.topology,
        sdwan,
        sdwan.members[1],
        topology_context=topology_context,
    )
    assert ambiguous_member["interface_resolution"] == "Ambiguous"
    assert ambiguous_member["effective_zone"] is None
    service_sla = sdwan.services[0].sla[0]
    status, target = resolve_sdwan_service_sla(
        sdwan,
        service_sla,
        index=topology_context.sdwan_index(sdwan),
    )
    assert status == "Resolved"
    assert target.latency_threshold == 35

    vlan_edge = next(
        edge for edge in derived.managed_switch_topology.edges
        if edge.relationship_type == "vlan_native"
    )
    assert vlan_edge.resolution == "Resolved"
    assert vlan_edge.target_id == 'interface:["root","vlan100"]'
    mclag_edges = [
        edge for edge in derived.managed_switch_topology.edges
        if edge.relationship_type == "mclag_peer" and edge.resolution == "Resolved"
    ]
    assert len(mclag_edges) == 2
    assert all(edge.target_id is not None for edge in mclag_edges)
    isl_edge = next(
        edge for edge in derived.managed_switch_topology.edges
        if edge.relationship_type == "isl_peer"
    )
    assert isl_edge.resolution == "Resolved source-reported peer"
    assert "not proof of an active cable or link" in isl_edge.evidence

    cycle_entries = [
        entry for entry in derived.topology.interfaces
        if entry.name in {"cycle-a", "cycle-b"}
    ]
    assert cycle_entries
    assert all(any("cycle" in issue.lower() for issue in entry.issues) for entry in cycle_entries)
