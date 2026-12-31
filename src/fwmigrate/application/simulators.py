"""Transport-independent traffic simulators and structural config-diff services."""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

from fwmigrate.analysis.configuration.diff import (
    diff_cisco_asa_configs,
    diff_fortigate_configs,
    diff_paloalto_configs,
)
from fwmigrate.analysis.configuration.juniper_diff import diff_juniper_configs
from fwmigrate.analysis.traffic.juniper_route_lookup import lookup_juniper_configured_routes
from fwmigrate.analysis.traffic.packet_trace import (
    trace_cisco_asa_packet,
    trace_fortigate_packet,
    trace_paloalto_packet,
)
from fwmigrate.analysis.traffic.policy_lookup import (
    evaluate_cisco_asa_policy_lookup,
    evaluate_fortigate_policy_lookup,
    evaluate_paloalto_policy_lookup,
)
from fwmigrate.analysis.traffic.route_lookup import (
    lookup_cisco_asa_route,
    lookup_fortigate_route,
    lookup_paloalto_route,
)
from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import SourceLimitError, ValidationError
from fwmigrate.application.simulator_contracts import SUPPORTED_POLICY_VENDORS, SUPPORTED_ROUTE_VENDORS
from fwmigrate.application.source.intake import decode_configuration
from fwmigrate.collection.snapshot import MAX_BYTES, sanitize_source

def _extract_config(vendor: str, entry: AnalysisResult) -> Any:
    if vendor == "fortigate":
        return entry.analysis.extracted.config
    return entry.analysis.config


def _validate_same_vendor_text(vendor: str, text: str) -> None:
    stripped = text.lstrip()
    looks_xml = stripped.startswith("<")
    if vendor == "palo_alto" and (not looks_xml or "<config" not in stripped[:4096]):
        raise ValidationError("Comparison file does not appear to be a Palo Alto PAN-OS XML configuration.")
    if vendor == "fortigate" and (stripped.startswith("<?xml") or stripped.startswith("<config")):
        raise ValidationError("Comparison file appears to be XML, expected a FortiGate CLI configuration.")
    if vendor == "cisco_asa" and (stripped.startswith("<?xml") or stripped.startswith("<config")):
        raise ValidationError("Comparison file appears to be XML, expected a Cisco ASA CLI configuration.")


class SimulatorsService:
    """Runs policy lookup, route lookup, packet trace, and structural config diff."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def policy_lookup(self, entry: AnalysisResult, params: dict[str, Any]) -> dict[str, Any]:
        vendor = entry.source_vendor
        if vendor not in SUPPORTED_POLICY_VENDORS:
            raise ValidationError(f"This diagnostic supports {', '.join(sorted(SUPPORTED_POLICY_VENDORS))} only")
        cfg = _extract_config(vendor, entry)
        if vendor == "fortigate":
            result = evaluate_fortigate_policy_lookup(
                cfg,
                lookup_cache=entry.analysis.derived.policy_lookup_cache,
                vdom=params.get("vdom"),
                src_iface=str(params.get("src_iface") or "any"),
                dst_iface=str(params.get("dst_iface") or "any"),
                src_addr=str(params.get("src_addr") or ""),
                dst_addr=str(params.get("dst_addr") or ""),
                protocol=str(params.get("protocol") or "any"),
            )
        elif vendor == "cisco_asa":
            result = evaluate_cisco_asa_policy_lookup(
                cfg,
                context=params.get("context") or params.get("scope"),
                src_iface=str(params.get("src_iface") or params.get("src_zone") or "any"),
                dst_iface=str(params.get("dst_iface") or params.get("dst_zone") or "any"),
                src_addr=str(params.get("src_addr") or ""),
                dst_addr=str(params.get("dst_addr") or ""),
                dst_port=str(params.get("dst_port") or ""),
                protocol=str(params.get("protocol") or "any"),
            )
        else:
            result = evaluate_paloalto_policy_lookup(
                cfg,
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

    def route_lookup(self, entry: AnalysisResult, params: dict[str, Any]) -> dict[str, Any]:
        vendor = entry.source_vendor
        if vendor not in SUPPORTED_ROUTE_VENDORS:
            raise ValidationError(f"This diagnostic supports {', '.join(sorted(SUPPORTED_ROUTE_VENDORS))} only")
        cfg = _extract_config(vendor, entry)
        dest_ip = str(params.get("dest_ip") or "")
        if vendor == "fortigate":
            vrf = params.get("vrf")
            if vrf is not None and (isinstance(vrf, bool) or not isinstance(vrf, int) or vrf < 0):
                raise ValidationError("VRF must be a non-negative integer")
            result = lookup_fortigate_route(cfg, dest_ip, vdom=params.get("vdom"), vrf=vrf)
        elif vendor == "palo_alto":
            result = lookup_paloalto_route(
                cfg,
                dest_ip,
                virtual_router=str(params.get("virtual_router") or "all"),
            )
        elif vendor == "cisco_asa":
            result = lookup_cisco_asa_route(
                cfg,
                dest_ip,
                derived=entry.analysis.derived,
                context=params.get("context") or params.get("virtual_router"),
            )
        elif vendor == "checkpoint":
            from fwmigrate.analysis.traffic.checkpoint_route_lookup import lookup_checkpoint_configured_routes

            result = lookup_checkpoint_configured_routes(cfg, dest_ip, gateway=params.get("gateway_context"), routing_instance=params.get("routing_instance"))
        else:
            result = lookup_juniper_configured_routes(
                cfg,
                dest_ip,
                routing_instance=params.get("routing_instance"),
                inactive_hierarchies=tuple(
                    entry.analysis.derived.inheritance_view.get("inactive_hierarchies", ())
                ),
            )
        return {"success": True, **result}

    def packet_trace(self, entry: AnalysisResult, params: dict[str, Any]) -> dict[str, Any]:
        vendor = entry.source_vendor
        if vendor not in SUPPORTED_POLICY_VENDORS:
            raise ValidationError(f"This diagnostic supports {', '.join(sorted(SUPPORTED_POLICY_VENDORS))} only")
        cfg = _extract_config(vendor, entry)
        check_return = params.get("check_return")
        check_return_flag = True if check_return is None else bool(check_return)
        if vendor == "fortigate":
            result = trace_fortigate_packet(
                cfg,
                src_ip=str(params.get("src_ip") or ""),
                dst_ip=str(params.get("dst_ip") or ""),
                dst_port=str(params.get("dst_port") if params.get("dst_port") is not None else "443"),
                protocol=str(params.get("protocol") or "tcp"),
                vdom=params.get("vdom"),
                ingress_interface=params.get("ingress_interface"),
                effective_values=entry.analysis.derived.effective_values,
                transformation_context=entry.analysis.derived.transformation_context,
                policy_lookup_cache=entry.analysis.derived.policy_lookup_cache,
                source_nat=entry.analysis.derived.nat,
                check_return=check_return_flag,
            )
        elif vendor == "cisco_asa":
            result = trace_cisco_asa_packet(
                cfg,
                derived=entry.analysis.derived,
                src_ip=str(params.get("src_ip") or ""),
                dst_ip=str(params.get("dst_ip") or ""),
                dst_port=str(params.get("dst_port") if params.get("dst_port") is not None else "443"),
                protocol=str(params.get("protocol") or "tcp"),
                context=params.get("context") or params.get("virtual_router"),
                ingress_interface=params.get("ingress_interface"),
                check_return=check_return_flag,
            )
        else:
            result = trace_paloalto_packet(
                cfg,
                src_ip=str(params.get("src_ip") or ""),
                dst_ip=str(params.get("dst_ip") or ""),
                dst_port=str(params.get("dst_port") if params.get("dst_port") is not None else "443"),
                protocol=str(params.get("protocol") or "tcp"),
                virtual_router=str(params.get("virtual_router") or "all"),
                scope=params.get("scope"),
                check_return=check_return_flag,
            )
        return {"success": True, **result}

    def analyze_comparison_source(
        self,
        vendor: str,
        *,
        raw_bytes: bytes | None = None,
        filename: str | None = None,
        compare_source: dict[str, Any] | str | None = None,
        max_bytes: int | None = None,
    ) -> tuple[Any, str]:
        limit = int(max_bytes or self.deps.max_source_bytes or MAX_BYTES)
        if raw_bytes is not None:
            if len(raw_bytes) > limit:
                raise SourceLimitError("Source configuration exceeds the size limit.")
            raw_text = decode_configuration(raw_bytes)
            _validate_same_vendor_text(vendor, raw_text)
            sanitized = sanitize_source(vendor, raw_text)
            name = os.path.basename(filename or "") or "Comparison"
        else:
            if isinstance(compare_source, str):
                try:
                    compare_source = json.loads(compare_source)
                except json.JSONDecodeError as exc:
                    raise ValidationError("Invalid comparison source payload") from exc
            if not isinstance(compare_source, dict) or not isinstance(compare_source.get("source_text"), str):
                raise ValidationError("A comparison configuration file is required")
            src_vendor = compare_source.get("vendor")
            if src_vendor and str(src_vendor).strip().lower() != vendor:
                raise ValidationError("Comparison configuration vendor does not match active configuration vendor")
            raw_text = compare_source["source_text"]
            if len(raw_text) > MAX_BYTES or len(raw_text.encode("utf-8")) > MAX_BYTES:
                raise SourceLimitError("Comparison configuration exceeds the size limit.")
            _validate_same_vendor_text(vendor, raw_text)
            sanitized = sanitize_source(vendor, raw_text)
            name = str(compare_source.get("source_name") or "Comparison")[:255]

        hasher = hashlib.sha256()
        hasher.update(sanitized.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(vendor.encode("utf-8"))
        digest = hasher.hexdigest()

        cache = self.deps.analysis_cache
        reporter = self.deps.source_reporters.get(vendor)
        if cache is not None:
            analysis = cache.get_or_load(vendor, digest, lambda: reporter.analyze_source(sanitized))
        else:
            analysis = reporter.analyze_source(sanitized)
        return analysis, name

    def config_diff(
        self,
        before_entry: AnalysisResult,
        after_analysis: Any,
        *,
        after_name: str,
    ) -> dict[str, Any]:
        vendor = before_entry.source_vendor
        before_name = before_entry.source_name or "Current"
        if vendor == "fortigate":
            result = diff_fortigate_configs(
                before_entry.analysis.extracted.config,
                after_analysis.extracted.config,
                before_name=before_name,
                after_name=after_name,
            )
        elif vendor == "palo_alto":
            result = diff_paloalto_configs(
                before_entry.analysis.config,
                after_analysis.config,
                before_name=before_name,
                after_name=after_name,
            )
        elif vendor == "cisco_asa":
            result = diff_cisco_asa_configs(
                before_entry.analysis.config,
                after_analysis.config,
                before_name=before_name,
                after_name=after_name,
            )
        elif vendor == "juniper_srx":
            result = diff_juniper_configs(
                before_entry.analysis,
                after_analysis,
                before_name=before_name,
                after_name=after_name,
            )
        else:
            raise ValidationError("Config diff supports fortigate, palo_alto, cisco_asa, and juniper_srx only")
        return {"success": True, **result}
