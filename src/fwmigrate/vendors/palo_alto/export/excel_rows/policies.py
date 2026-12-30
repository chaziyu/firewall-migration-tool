"""PAN-OS Excel row builders (policies)."""

from __future__ import annotations

from typing import Any, Iterator

from collections import defaultdict
from itertools import chain
import json

from ...identity import source_identity
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from ...relationships.ordering import effective_order_index, reported_effective_order, rule_positions

from .shared import (
    _PANExcelContext,
    _additional_settings,
    _base,
    _reference_text,
    _reference_evidence,
    _text,
)


def _anti_spyware_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    fields = {"Cloud Inline Analysis": "cloud_inline_analysis", "Botnet Domains": "botnet_domains",
              "Rules": "rules", "Threat Exceptions": "threat_exceptions", "Description": "description"}
    for item in context.config.security.anti_spyware_profiles:
        row = _base(context, item, "anti-spyware-profile")
        row.update({header: _text(getattr(item, attribute, None)) for header, attribute in fields.items()})
        for header, attribute in (("DNS Security Categories", "dns_security_categories"),
                              ("Advanced DNS Security Categories", "advanced_dns_security_categories"),
                              ("DNS Signature Lists", "dns_signature_lists"),
                              ("DNS Allow List", "dns_allow_list"),
                              ("DNS Threat Exceptions", "dns_threat_exceptions"),
                              ("Inline Cloud Models", "inline_cloud_models"),
                              ("Signature Exceptions", "signature_exceptions")):
            categories = getattr(item, attribute)
            row[header] = "; ".join(_text(category.model_dump(exclude_none=True, exclude={"explicit_fields"}))
                                    for category in categories) if categories else None
        row["DNS Sinkhole"] = _text(item.dns_sinkhole.model_dump(exclude_none=True, exclude={"explicit_fields"})) if item.dns_sinkhole else None
        yield row

def _vulnerability_profile_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item in context.config.security.vulnerability_profiles:
        row = _base(context, item, "vulnerability-profile")
        row.update({"Rule Count": len(item.rules or ()), "Exception Count": len(item.exceptions or ()), "Inline Models": _text(item.inline_models)})
        yield row
    return

def _vulnerability_child_rows(context: _PANExcelContext, child_attr: str) -> Iterator[dict[str, Any]]:
    is_exception = child_attr == "exceptions"
    for profile in context.config.security.vulnerability_profiles:
        for child in getattr(profile, child_attr, None) or ():
            row = _base(context, profile, "vulnerability-exception" if is_exception else "vulnerability-rule")
            block_ip = child.block_ip
            row.update({"Profile": profile.name,
                        "Rule Name" if not is_exception else "Exception Name": child.name,
                        "Threat Name": getattr(child, "threat_name", None), "Host": getattr(child, "host", None),
                        "Vendor IDs": _text(getattr(child, "vendor_ids", None)), "CVEs": _text(getattr(child, "cves", None)), "Severities": _text(getattr(child, "severities", None)),
                        "Category": getattr(child, "category", None), "Action": child.action,
                        "Block IP Track By": block_ip.track_by if block_ip else None,
                        "Block IP Duration": block_ip.duration if block_ip else None,
                        "Packet Capture": child.packet_capture,
                        "Time Interval": getattr(child, "time_interval", None), "Time Threshold": getattr(child, "time_threshold", None),
                        "Time Track By": getattr(child, "time_track_by", None),
                        "Exempt IP Configuration": _text(getattr(child, "exempt_ips", None)),
                        "Additional Settings": _text(child.raw_extra)})
            yield row
    return

def _security_policy_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    configured = {id(item) for item in context.config.firewall.security_rules}
    order = effective_order_index(context.derived.policy_order)
    for item, position in chain(rule_positions(context.config.firewall.security_rules), rule_positions(context.config.firewall.default_security_rules)):
        profile = item.profile_setting
        is_default = id(item) not in configured
        row = _base(context, item, "default-security-rule" if is_default else "policy")
        row["Rule Origin"] = "Default" if is_default else "Configured"
        row["Unresolved References"] = _reference_evidence(context, item, "default-security-rule" if is_default else "policy", unresolved_only=True)
        row.update({"Rule Position": position, "Source Order": item.source_order, "Rulebase Position": item.rulebase_position,
                    "Effective Order": reported_effective_order(item, order, "default" if is_default else "security"),
                    "Rule UUID": item.raw_extra.get("@attributes", {}).get("uuid"),
                    "Rule Type": getattr(item, "rule_type", None), "From Zones": _text(getattr(item, "from_zones", None)), "To Zones": _text(getattr(item, "to_zones", None)),
                    "Source Addresses": _text(getattr(item, "source", None)), "Source Negate": getattr(item, "negate_source", None), "Source Users": _text(getattr(item, "source_user", None)),
                    "Destination Addresses": _text(getattr(item, "destination", None)), "Destination Negate": getattr(item, "negate_destination", None),
                    "Source HIP": _text(getattr(item, "source_hip", None)), "Destination HIP": _text(getattr(item, "destination_hip", None)),
                    "HIP Profiles": _text(getattr(item, "hip_profiles", None)), "SaaS Users": _text(getattr(item, "saas_user_list", None)),
                    "SaaS Tenants": _text(getattr(item, "saas_tenant_list", None)),
                    "Disable Server Response Inspection": getattr(item, "disable_server_response_inspection", None),
                    "Applications": _text(getattr(item, "application", None)), "Services": _text(getattr(item, "service", None)), "Categories": _text(getattr(item, "category", None)),
                    "Schedule": getattr(item, "schedule", None), "Tags": _text(item.tags), "Action": item.action, "Disabled": item.disabled,
                    "ICMP Unreachable": getattr(item, "icmp_unreachable", None), "Disable Inspect": getattr(item, "disable_inspect", None),
                    "Group Tag": getattr(item, "group_tag", None),
                    "URL Filtering": _text((profile.profiles or {}).get("url-filtering") if profile else None),
                    "Data Filtering": _text((profile.profiles or {}).get("data-filtering") if profile else None),
                    "File Blocking": _text((profile.profiles or {}).get("file-blocking") if profile else None),
                    "WildFire Analysis": _text((profile.profiles or {}).get("wildfire-analysis") if profile else None),
                    "Antivirus": _text((profile.profiles or {}).get("virus") if profile else None),
                    "Anti-Spyware": _text((profile.profiles or {}).get("spyware") if profile else None),
                    "Vulnerability Profile": _text((profile.profiles or {}).get("vulnerability") if profile else None),
                    "Profile Group": _text(profile.groups if profile else None), "Log Setting": item.log_setting, "Log Start": item.log_start, "Log End": item.log_end,
                    "Description": item.description, "Resolved Source References": _reference_text(context, item, {"source"}),
                    "Resolved Destination References": _reference_text(context, item, {"destination"})})
        target = getattr(item, "target", None)
        if target is not None:
            devices = [device.model_dump(mode="json", exclude_none=True) for device in target.devices] if target.devices is not None else None
            row.update({"Target Negate": target.negate,
                        "Target Devices": json.dumps(devices, ensure_ascii=False) if devices else None,
                        "Target Tags": _text(target.tags),
                        "Additional Settings": _additional_settings(item.raw_extra, target.raw_extra)})
        yield row

def _nat_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    derived_by_identity = defaultdict(list)
    for entry in context.derived.nat:
        key = (entry.source_path, entry.name, entry.source_order, pan_scope_identity(entry.source_scope) if entry.source_scope else None, entry.rulebase_position)
        derived_by_identity[key].append(entry)
    order = effective_order_index(context.derived.nat_order)
    for item, position in rule_positions(context.config.nat.rules):
        effective = reported_effective_order(item, order, "nat")
        source, destination, dynamic = item.source_translation, item.destination_translation, item.dynamic_destination_translation
        matches = derived_by_identity.get((item.source_path, item.name, item.source_order, pan_scope_identity(item.scope) if item.scope else None, item.rulebase_position), ())
        derived = matches[0] if len(matches) == 1 else None
        row = _base(context, item, "nat")
        row["Unresolved References"] = _reference_evidence(context, item, "nat", unresolved_only=True)
        row["Translation Summary"] = (
            "Source + destination" if source is not None and (destination is not None or dynamic is not None)
            else "Source" if source is not None
            else "Destination" if destination is not None or dynamic is not None
            else "No translation configured"
        )
        nested = {}
        for name, translation in (("source_translation", source), ("destination_translation", destination),
                                  ("dynamic_destination_translation", dynamic)):
            if translation is None:
                continue
            settings = dict(translation.raw_extra)
            fallback = getattr(translation, "fallback", None)
            if fallback is not None:
                settings["fallback"] = fallback
            rewrite = getattr(translation, "dns_rewrite", None)
            if rewrite is not None and rewrite.raw_extra:
                settings["dns_rewrite"] = rewrite.raw_extra
            if settings:
                nested[name] = settings
        row["Additional Settings"] = _additional_settings(item.raw_extra, nested)
        row.update({"Rule Position": position, "Source Order": item.source_order, "Rulebase Position": item.rulebase_position, "Effective Order": effective,
                    "Rule UUID": item.raw_extra.get("@attributes", {}).get("uuid"),
                    "Active-Active Device Binding": item.active_active_device_binding, "Group Tag": item.group_tag,
                    "From Zones": _text(item.from_zones), "To Zones": _text(item.to_zones), "Source Addresses": _text(item.source), "Destination Addresses": _text(item.destination),
                    "Service": item.service, "NAT Type": item.nat_type, "To Interface": item.to_interface, "Source Translation Type": getattr(source, "translation_type", None),
                    "Source Translated Addresses": _text(getattr(source, "translated_addresses", None) or getattr(source, "translated_address", None)),
                    "Source Interface": getattr(source, "interface", None), "Source Interface Address": getattr(source, "ip", None), "Source Bi-Directional": getattr(source, "bi_directional", None),
                    "Destination Translated Address": getattr(destination, "translated_address", None), "Destination Translated Port": getattr(destination, "translated_port", None),
                    "Destination Translation Type": "destination-translation" if destination else "dynamic-destination-translation" if dynamic else None,
                    "Destination DNS Rewrite": ("yes" if destination.dns_rewrite else None) if destination else getattr(getattr(dynamic, "dns_rewrite", None), "enabled", None),
                    "DNS Rewrite Direction": getattr(getattr(destination, "dns_rewrite", None), "direction", None) or getattr(getattr(dynamic, "dns_rewrite", None), "direction", None),
                    "Dynamic Destination Address": _text(getattr(dynamic, "translated_addresses", None)), "Dynamic Destination Port": getattr(dynamic, "translated_port", None),
                    "Dynamic Destination Distribution": getattr(dynamic, "distribution", None), "Derived Source Translation Mode": derived.source_translation_mode if derived else None,
                    "Derived Destination Translation Mode": derived.destination_translation_mode if derived else None,
                    "Resolved Translation References": _text(f"{resolution.reference_name} -> {resolution.status}" for resolution in context.references_by_owner.get(("nat", source_identity(item)), ()) if resolution.owner_field.startswith(("source_translation.", "destination_translation.", "dynamic_destination_translation."))), "Disabled": item.disabled, "Tags": _text(item.tags), "Description": item.description})
        yield row
