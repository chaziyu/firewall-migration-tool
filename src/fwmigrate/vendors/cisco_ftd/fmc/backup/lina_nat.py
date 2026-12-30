"""Archived LINA NAT evidence using the existing ASA NAT command evaluator.

LINA and FMC object namespaces are deliberately separate. Rules describe the
archived CLI syntax, not FMC NAT policy assignments or live packet behavior.
"""
from __future__ import annotations

import re
from collections import Counter
from ipaddress import ip_address, ip_network

from fwmigrate.vendors.cisco_asa.parser import CiscoASAParser
from ...model import (
    CiscoFTDAutoNATRule, CiscoFTDManualNATRule, CiscoFTDNATPolicy, CiscoFTDReference,
)
from .provenance import lina_source_provenance

PLANE = "fmc-backup-lina"
_NAME = r"[A-Za-z0-9_.:/@+-]{1,256}"
_OBJECT = re.compile(r"object network (" + _NAME + r")", re.I)
_NAT = re.compile(r"nat \(" + _NAME + "," + _NAME + r"\) .+", re.I)
_TOKEN = re.compile(_NAME)
_MAX_RULES = 25_000
# Keep the recognized grammar closed; do not export free-form descriptions
# or arbitrary unparsed CLI tokens.
_OPTIONS = {"dns", "no-proxy-arp", "route-lookup", "inactive", "unidirectional", "net-to-net"}


def _safe_nat(line):
    line = re.split(r"\s+description(?:\s|$)", line, maxsplit=1, flags=re.I)[0]
    if len(line) > 4096 or not _NAT.fullmatch(line):
        return None
    tail = line.split(")", 1)[1].split()
    if not tail or len(tail) > 40 or not all(_TOKEN.fullmatch(token) for token in tail):
        return None
    return line


def _ref(name):
    if name:
        try:
            ip_address(name)
            return CiscoFTDReference(value=name, source_type="lina-literal")
        except ValueError:
            try:
                ip_network(name, strict=True)
                return CiscoFTDReference(value=name, source_type="lina-literal")
            except ValueError:
                pass
    return CiscoFTDReference(name=name, source_type="lina-operand") if name else None


def _common(config, rule, context, member):
    values = {
        "name": rule.name,
        "source_plane": PLANE,
        "source_context": context,
        "source_interface": _ref(rule.source_interface),
        "destination_interface": _ref(rule.destination_interface),
        "nat_type": rule.source_mode,
        "enabled": not rule.inactive,
        "position": rule.source_sequence,
        "observed_collection_order": rule.source_order,
        "source_attributes": {
            "backup_member": member,
            "backup_source_verified": False,
            "source_line_number": rule.source_order,
            "lina_section_order": rule.section_order,
            "lina_parser_status": rule.extraction_status,
            **lina_source_provenance(
                config,
                member=member,
                source_path="lina/nat",
                resource_kind="nat-rule",
                line_start=rule.source_order,
            ),
        },
        "raw_extra": {"lina_namespace": True, "effective_order_verified": False},
    }
    for name in ("dns", "route_lookup", "no_proxy_arp"):
        if name in rule.explicit_fields:
            values[name] = getattr(rule, name)
    if rule.mapped_source_mode == "interface":
        values["interface_pat"] = True
    return values


def _direction(item):
    attrs = item.source_attributes
    return tuple(k for k in ("source", "destination") if attrs.get(k + "_port"))


def _project(config, rule, context, member, services):
    if (rule.extraction_status in {"PARSE_ERROR", "SOURCE_ONLY"}
            or not rule.real_source or not rule.mapped_source or rule.raw_options
            or set(rule.options) - _OPTIONS):
        return None
    common = _common(config, rule, context, member)
    extra = common["raw_extra"]
    extra.update(source_order=rule.source_order, section_order=rule.source_order_within_section)
    for key in ("unidirectional", "net_to_net", "pat_pool", "pat_pool_options", "mapped_source_address_family"):
        if value := getattr(rule, key):
            extra[key] = value
    if rule.section == "object" and not rule.destination_mode:
        if rule.original_service or rule.translated_service:
            if rule.service_protocol not in {"tcp", "udp"} or not all((rule.original_service, rule.translated_service)):
                return None
            extra["service_protocol"] = rule.service_protocol
            extra["original_service"] = rule.original_service
            extra["translated_service"] = rule.translated_service
        return CiscoFTDAutoNATRule(
            **common, original_network=_ref(rule.real_source),
            translated_network=_ref(rule.mapped_source), owning_network=_ref(rule.owning_object))
    if rule.section not in {"manual", "after-auto"}:
        return None
    if rule.destination_mode and (rule.destination_mode != "static"
                                  or not rule.real_destination or not rule.mapped_destination):
        return None
    service_fields = {}
    if rule.service_operand_1 or rule.service_operand_2:
        first, second = rule.service_operand_1, rule.service_operand_2
        left, right = services.get(first), services.get(second)
        if not left or not right or left.protocol != right.protocol or not left.protocol:
            return None
        directions = _direction(left)
        if not directions or directions != _direction(right):
            return None
        # Twice NAT uses real -> mapped for source and mapped -> real for destination.
        # Both are in original -> translated packet order.
        for direction in directions:
            service_fields[f"original_{direction}_service"] = _ref(first)
            service_fields[f"translated_{direction}_service"] = _ref(second)
        extra["service_directions"] = list(directions)
    # Cisco twice NAT destination syntax is MAPPED REAL, while the FTD
    # report uses original (mapped/inbound) and translated (real/internal).
    return CiscoFTDManualNATRule(
        **common, section="AFTER_AUTO" if rule.section == "after-auto" else "BEFORE_AUTO",
        original_source=_ref(rule.real_source), translated_source=_ref(rule.mapped_source),
        original_destination=_ref(rule.mapped_destination),
        translated_destination=_ref(rule.real_destination),
        **service_fields,
    )


def add_lina_nat(config, text, member):
    """Extract only supported NAT syntax, retaining counts of omitted rules."""
    parser = CiscoASAParser("")
    context = f"archive:{config.source_metadata.get('archive_id')}/revision:{config.source_metadata.get('revision')}"
    services = {}
    for item in config.protocol_port_objects:
        if (item.source_plane == PLANE and item.source_context == context
                and item.source_attributes.get("backup_member") == member
                and item.source_attributes.get("definition_complete") and item.name):
            services[item.name] = item if item.name not in services and "#line:" not in (item.source_id or "") else None

    def reject(line, reason):
        counts["unmapped"] += 1
        config.unsupported_evidence.append({"source_path": f"fmc-backup/lina/nat/{line}", "reason": reason})

    owner = None
    counts = Counter()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not raw[:1].isspace():
            match = _OBJECT.fullmatch(line)
            owner = match.group(1) if match else None
        if not line.casefold().startswith("nat "):
            continue
        counts["candidates"] += 1
        if counts["candidates"] > _MAX_RULES:
            counts["limit_reached"] = 1
            break
        safe = _safe_nat(line)
        if safe is None or (raw[:1].isspace() and owner is None):
            reject(number, "Unsupported NAT syntax or missing owner")
            continue
        before = len(parser.config.nat_rules)
        parser._parse_nat_line(safe, number, owning_object=owner if raw[:1].isspace() else None)
        if len(parser.config.nat_rules) == before:
            reject(number, "Unparsed NAT command")
    policy = CiscoFTDNATPolicy(
        name="Archived LINA NAT", source_plane=PLANE, source_context=context,
        source_attributes={"synthetic_container": True, "backup_source_verified": False},
        manual_rules_before_auto=[], auto_rules=[], manual_rules_after_auto=[],
    )
    for rule in parser.config.nat_rules:
        projected = _project(config, rule, context, member, services)
        if projected is None:
            reject(rule.source_order, "Unverified NAT service operands" if rule.service_operand_1 else "Unsupported NAT options or translation")
            continue
        if isinstance(projected, CiscoFTDAutoNATRule):
            policy.auto_rules.append(projected)
        elif projected.section == "AFTER_AUTO":
            policy.manual_rules_after_auto.append(projected)
        else:
            policy.manual_rules_before_auto.append(projected)
        counts["mapped"] += 1
    if counts["mapped"]:
        config.nat_policies.append(policy)
    if counts["candidates"]:
        config.source_metadata["coverage"]["nat"] = {
            "status": "PARTIAL",
            "reason": "Archived LINA NAT syntax; effective order, operands and FMC assignment unverified",
        }
    config.source_metadata["lina_nat_evidence"] = dict(counts)
    if counts["unmapped"] or counts["limit_reached"]:
        config.unsupported_evidence.append({
            "source_path": "fmc-backup/lina/nat",
            "reason": f"Unmapped LINA NAT candidates: {counts['unmapped']}; limit reached: {bool(counts['limit_reached'])}",
        })
    return counts["mapped"]
