"""Bounded PacketFlow Simulation Evaluator for ASA vs FortiGate Semantic Safety Tests.

Note: This is a bounded packet-flow evaluator for supported migration scope verification,
NOT a full formal equivalence prover across all device runtime states.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address

from ..models import ASAFGMigrationPlan, PlanningStatus, ValidationStatus
from ..planning.nat import NATPlanResult
from ..planning.policies import PolicyPlanResult
from ..planning.routes import RoutePlanResult
from ..planning.topology import TopologyPlanResult
from ..semantics.address_space import TriState
from ..semantics.egress_proof import prove_egress
from ..semantics.traffic_match import PortRange, TrafficMatch


@dataclass(frozen=True, slots=True)
class PacketFlow:
    ingress_interface: str
    source_ip: str
    destination_ip: str
    protocol: int
    source_port: int | None = None
    destination_port: int | None = None


@dataclass(frozen=True, slots=True)
class PacketFlowResult:
    action: str  # "accept" | "deny" | "blocked" | "unknown"
    effective_egress: str | None = None
    translated_source_ip: str | None = None
    translated_destination_ip: str | None = None
    translated_source_port: int | None = None
    translated_destination_port: int | None = None
    matched_policy: str | None = None
    matched_nat: str | None = None
    vpn_tunnel: str | None = None


def evaluate_packet_flow_on_source(
    flow: PacketFlow,
    *,
    policies: PolicyPlanResult,
    nat: NATPlanResult,
    routes: RoutePlanResult,
    topology: TopologyPlanResult,
    vpn_spaces: tuple[tuple[str, object, str], ...] = (),
) -> PacketFlowResult:
    """Evaluate bounded source ASA packet behavior using derived policy/NAT/route domains."""
    from ..semantics.address_space import AddressSpace

    src_sp = AddressSpace.from_host(flow.source_ip)
    dst_sp = AddressSpace.from_host(flow.destination_ip)
    pkt_match = TrafficMatch(
        source_context=None,
        ingress_interfaces=(flow.ingress_interface,),
        address_family="ipv4",
        source_space=src_sp,
        destination_space=dst_sp,
        protocols=(flow.protocol,),
        source_ports=(PortRange(flow.source_port, flow.source_port),) if flow.source_port is not None else (),
        destination_ports=(PortRange(flow.destination_port, flow.destination_port),) if flow.destination_port is not None else (),
    )

    # 1. Determine egress via route proof
    proof = prove_egress(
        destination_space=dst_sp,
        address_family="ipv4",
        topology=topology,
        routes=routes,
        vpn_spaces=vpn_spaces,
        allow_default_route=True,
    )
    egress = proof.target_egress_interfaces[0] if len(proof.target_egress_interfaces) == 1 else None

    # 2. Evaluate VIP / DNAT first (post-8.3 ASA ACL checks real destination)
    trans_dst_ip = flow.destination_ip
    trans_dst_port = flow.destination_port
    matched_nat: str | None = None
    for vip in nat.vip_records:
        if vip["mapped_space"].contains_ip(flow.destination_ip) is TriState.TRUE:
            if not vip["has_service_constraint"] or (
                vip["protocol"] == flow.protocol
                and vip["mapped_port"]
                and flow.destination_port is not None
                and vip["mapped_port"].start <= flow.destination_port <= vip["mapped_port"].end
            ):
                # Map to real IP
                from ipaddress import IPv4Address

                trans_dst_ip = str(IPv4Address(vip["real_space"].intervals[0][0]))
                if vip["real_port"] is not None:
                    trans_dst_port = vip["real_port"].start
                matched_nat = vip["rule_name"]
                break

    # 3. Evaluate ACL first-match against real IP
    real_dst_sp = AddressSpace.from_host(trans_dst_ip)
    acl_pkt = TrafficMatch(
        source_context=None,
        ingress_interfaces=(
            topology.bindings_by_nameif[flow.ingress_interface].target_policy_interface
            if flow.ingress_interface in topology.bindings_by_nameif
            else flow.ingress_interface,
        ),
        address_family="ipv4",
        source_space=src_sp,
        destination_space=real_dst_sp,
        protocols=(flow.protocol,),
        source_ports=pkt_match.source_ports,
        destination_ports=(PortRange(trans_dst_port, trans_dst_port),) if trans_dst_port is not None else (),
    )

    action = "deny"
    matched_pol: str | None = None
    for rec in sorted(policies.match_records, key=lambda r: r.rule_order):
        if rec.inactive:
            continue
        # Compare ignoring egress for ingress ASA ACL check
        m = TrafficMatch(
            source_context=rec.match.source_context,
            ingress_interfaces=rec.match.ingress_interfaces,
            egress_interfaces=(),
            address_family=rec.match.address_family,
            source_space=rec.match.source_space,
            destination_space=rec.match.destination_space,
            protocols=rec.match.protocols,
            protocol_unknown=rec.match.protocol_unknown,
            source_ports=rec.match.source_ports,
            destination_ports=rec.match.destination_ports,
            ports_unknown=rec.match.ports_unknown,
        )
        ov = m.overlaps(acl_pkt)
        if ov is TriState.UNKNOWN:
            return PacketFlowResult("unknown", egress, flow.source_ip, trans_dst_ip, flow.source_port, trans_dst_port, rec.item_id, matched_nat)
        if ov is TriState.TRUE:
            action = rec.action
            matched_pol = rec.item_id
            break

    # 4. Evaluate SNAT precedence
    trans_src_ip = flow.source_ip
    for nd in sorted(nat.domains, key=lambda d: d.effective_order or 10**9):
        if nd.inactive:
            continue
        if nd.real_source.contains_ip(flow.source_ip) is TriState.TRUE and nd.real_destination.contains_ip(trans_dst_ip) is TriState.TRUE:
            if nd.nat_kind == "identity":
                matched_nat = nd.rule_name
                trans_src_ip = flow.source_ip
                break
            elif nd.nat_kind in {"interface_pat", "pool_pat"}:
                matched_nat = nd.rule_name
                if nd.nat_kind == "interface_pat":
                    trans_src_ip = "interface_ip"
                elif nd.mapped_source.intervals:
                    from ipaddress import IPv4Address

                    trans_src_ip = str(IPv4Address(nd.mapped_source.intervals[0][0]))
                break

    return PacketFlowResult(
        action=action,
        effective_egress=egress,
        translated_source_ip=trans_src_ip,
        translated_destination_ip=trans_dst_ip,
        translated_source_port=flow.source_port,
        translated_destination_port=trans_dst_port,
        matched_policy=matched_pol,
        matched_nat=matched_nat,
    )


def evaluate_packet_flow_on_target(
    flow: PacketFlow,
    plan: ASAFGMigrationPlan,
    *,
    policies: PolicyPlanResult,
    nat: NATPlanResult,
    routes: RoutePlanResult,
    topology: TopologyPlanResult,
) -> PacketFlowResult:
    """Evaluate bounded FortiOS target packet behavior over planned items (post-block filtering)."""
    from ..semantics.address_space import AddressSpace

    items_by_id = {it.item_id: it for it in plan.items}
    src_sp = AddressSpace.from_host(flow.source_ip)

    # 1. Target VIP lookup (Central NAT DNAT happens pre-policy)
    trans_dst_ip = flow.destination_ip
    trans_dst_port = flow.destination_port
    matched_nat: str | None = None
    for vip in nat.vip_records:
        vip_item = items_by_id.get(vip["item_id"])
        if vip_item is None or vip_item.planning_status is not PlanningStatus.SUPPORTED or vip_item.validation_status in {
            ValidationStatus.BLOCKED,
            ValidationStatus.CONFLICT,
            ValidationStatus.DEPENDENCY_BLOCKED,
            ValidationStatus.SEMANTIC_BLOCKED,
        }:
            continue
        if vip["mapped_space"].contains_ip(flow.destination_ip) is TriState.TRUE:
            if not vip["has_service_constraint"] or (
                vip["protocol"] == flow.protocol
                and vip["mapped_port"]
                and flow.destination_port is not None
                and vip["mapped_port"].start <= flow.destination_port <= vip["mapped_port"].end
            ):
                from ipaddress import IPv4Address

                trans_dst_ip = str(IPv4Address(vip["real_space"].intervals[0][0]))
                if vip["real_port"] is not None:
                    trans_dst_port = vip["real_port"].start
                matched_nat = vip["rule_name"]
                break

    # 2. Target routing lookup on real destination
    real_dst_sp = AddressSpace.from_host(trans_dst_ip)
    proof = prove_egress(
        destination_space=real_dst_sp,
        address_family="ipv4",
        topology=topology,
        routes=routes,
        allow_default_route=True,
    )
    egress = proof.target_egress_interfaces[0] if len(proof.target_egress_interfaces) == 1 else None

    # 3. Target firewall policy lookup (Central NAT matches real destination IP + egress)
    ingress_target = (
        topology.bindings_by_nameif[flow.ingress_interface].target_policy_interface
        if flow.ingress_interface in topology.bindings_by_nameif
        else flow.ingress_interface
    )
    pkt = TrafficMatch(
        source_context=None,
        ingress_interfaces=(ingress_target,),
        egress_interfaces=(egress,) if egress else (),
        address_family="ipv4",
        source_space=src_sp,
        destination_space=real_dst_sp,
        protocols=(flow.protocol,),
        source_ports=(PortRange(flow.source_port, flow.source_port),) if flow.source_port is not None else (),
        destination_ports=(PortRange(trans_dst_port, trans_dst_port),) if trans_dst_port is not None else (),
    )

    action = "deny"
    matched_pol: str | None = None
    for rec in sorted(policies.match_records, key=lambda r: r.rule_order):
        pol_item = items_by_id.get(rec.item_id)
        if pol_item is None or rec.inactive:
            continue
        if pol_item.planning_status is not PlanningStatus.SUPPORTED or pol_item.validation_status in {
            ValidationStatus.BLOCKED,
            ValidationStatus.CONFLICT,
            ValidationStatus.DEPENDENCY_BLOCKED,
            ValidationStatus.SEMANTIC_BLOCKED,
        }:
            return PacketFlowResult("blocked", egress, flow.source_ip, trans_dst_ip, flow.source_port, trans_dst_port, rec.item_id, matched_nat)
        ov = rec.match.overlaps(pkt)
        if ov is TriState.UNKNOWN:
            return PacketFlowResult("unknown", egress, flow.source_ip, trans_dst_ip, flow.source_port, trans_dst_port, rec.item_id, matched_nat)
        if ov is TriState.TRUE:
            action = rec.action
            matched_pol = rec.item_id
            break

    # 4. Target Central SNAT lookup
    trans_src_ip = flow.source_ip
    for nd in sorted(nat.domains, key=lambda d: d.effective_order or 10**9):
        nat_item = items_by_id.get(nd.item_id)
        if nat_item is None or nd.inactive:
            continue
        if nat_item.validation_status in {
            ValidationStatus.BLOCKED,
            ValidationStatus.CONFLICT,
            ValidationStatus.DEPENDENCY_BLOCKED,
            ValidationStatus.SEMANTIC_BLOCKED,
        }:
            continue
        if nd.real_source.contains_ip(flow.source_ip) is TriState.TRUE and nd.real_destination.contains_ip(trans_dst_ip) is TriState.TRUE:
            if nd.nat_kind == "identity":
                matched_nat = nd.rule_name
                trans_src_ip = flow.source_ip
                break
            elif nd.nat_kind in {"interface_pat", "pool_pat"}:
                matched_nat = nd.rule_name
                if nd.nat_kind == "interface_pat":
                    trans_src_ip = "interface_ip"
                elif nd.mapped_source.intervals:
                    from ipaddress import IPv4Address

                    trans_src_ip = str(IPv4Address(nd.mapped_source.intervals[0][0]))
                break

    # Validate IP syntax sanity
    ip_address(flow.source_ip)
    ip_address(flow.destination_ip)
    return PacketFlowResult(
        action=action,
        effective_egress=egress,
        translated_source_ip=trans_src_ip,
        translated_destination_ip=trans_dst_ip,
        translated_source_port=flow.source_port,
        translated_destination_port=trans_dst_port,
        matched_policy=matched_pol,
        matched_nat=matched_nat,
    )
