"""Source simulator operations shared by HTTP and desktop transports."""

from __future__ import annotations

from typing import Any


def _config(vendor: str, analysis: Any):
    if vendor == "fortigate":
        return analysis.extracted.config
    if vendor == "palo_alto":
        return analysis.config
    raise ValueError("Simulators support fortigate and palo_alto only")


def run_policy_lookup(vendor: str, analysis: Any, params: dict[str, Any]) -> dict[str, Any]:
    config = _config(vendor, analysis)
    if vendor == "fortigate":
        from fwmigrate.source_reporting.policy_lookup import evaluate_fortigate_policy_lookup

        result = evaluate_fortigate_policy_lookup(
            config,
            vdom=params.get("vdom"),
            src_iface=str(params.get("src_iface") or "any"),
            dst_iface=str(params.get("dst_iface") or "any"),
            src_addr=str(params.get("src_addr") or ""),
            dst_addr=str(params.get("dst_addr") or ""),
            protocol=str(params.get("protocol") or "any"),
        )
    else:
        from fwmigrate.source_reporting.policy_lookup import evaluate_paloalto_policy_lookup

        result = evaluate_paloalto_policy_lookup(
            config,
            scope=params.get("scope"),
            policy_type=str(params.get("policy_type") or "security"),
            src_zone=str(params.get("src_zone") or "any"),
            dst_zone=str(params.get("dst_zone") or "any"),
            src_addr=str(params.get("src_addr") or ""),
            dst_addr=str(params.get("dst_addr") or ""),
            src_user=str(params.get("src_user") or "any"),
            dst_port=str(params.get("dst_port") or ""),
            protocol=str(params.get("protocol") or "any"),
        )
    return {"success": True, **result}


def run_route_lookup(vendor: str, analysis: Any, params: dict[str, Any]) -> dict[str, Any]:
    config = _config(vendor, analysis)
    dest_ip = str(params.get("dest_ip") or "")
    if vendor == "fortigate":
        from fwmigrate.source_reporting.route_lookup import lookup_fortigate_route

        result = lookup_fortigate_route(config, dest_ip, vdom=params.get("vdom"))
    else:
        from fwmigrate.source_reporting.route_lookup import lookup_paloalto_route

        result = lookup_paloalto_route(
            config,
            dest_ip,
            virtual_router=str(params.get("virtual_router") or "all"),
        )
    return {"success": True, **result}


def run_packet_trace(vendor: str, analysis: Any, params: dict[str, Any]) -> dict[str, Any]:
    config = _config(vendor, analysis)
    check_return = params.get("check_return")
    check_return_flag = True if check_return is None else bool(check_return)
    if vendor == "fortigate":
        from fwmigrate.source_reporting.packet_trace import trace_fortigate_packet

        result = trace_fortigate_packet(
            config,
            src_ip=str(params.get("src_ip") or ""),
            dst_ip=str(params.get("dst_ip") or ""),
            dst_port=str(params.get("dst_port") or "443"),
            protocol=str(params.get("protocol") or "tcp"),
            vdom=params.get("vdom"),
            check_return=check_return_flag,
        )
    else:
        from fwmigrate.source_reporting.packet_trace import trace_paloalto_packet

        result = trace_paloalto_packet(
            config,
            src_ip=str(params.get("src_ip") or ""),
            dst_ip=str(params.get("dst_ip") or ""),
            dst_port=str(params.get("dst_port") or "443"),
            protocol=str(params.get("protocol") or "tcp"),
            virtual_router=str(params.get("virtual_router") or "all"),
            scope=params.get("scope"),
            check_return=check_return_flag,
        )
    return {"success": True, **result}
