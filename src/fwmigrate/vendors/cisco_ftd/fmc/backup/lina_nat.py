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


def _common(rule, context, member):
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
        },
        "raw_extra": {"lina_namespace": True, "effective_order_verified": False},
    }
    for name in ("dns", "route_lookup", "no_proxy_arp"):
        if name in rule.explicit_fields:
            values[name] = getattr(rule, name)
    if rule.mapped_source_mode == "interface":
        values["interface_pat"] = True
    return values


def _project(rule, context, member):
    # Do not reduce PAT pools, twice-NAT service operands, legacy exemptions,
    # or unrecognized modifiers to a deceptively complete typed rule.
    symmetric_service = bool(
        rule.service_operand_1
        and rule.service_operand_2
        and rule.service_operand_1 == rule.service_operand_2
    )
    if (rule.extraction_status in {"PARSE_ERROR", "SOURCE_ONLY"}
            or not rule.real_source or not rule.mapped_source
            or rule.raw_options or rule.pat_pool or rule.pat_pool_options
            or rule.mapped_source_address_family
            or ((rule.service_operand_1 or rule.service_operand_2) and not symmetric_service)
            or rule.original_service
            or rule.translated_service or rule.unidirectional or rule.net_to_net
            or set(rule.options) - _OPTIONS):
        return None
    common = _common(rule, context, member)
    if rule.section == "object" and not rule.destination_mode and not symmetric_service:
        return CiscoFTDAutoNATRule(
            **common, original_network=_ref(rule.real_source),
            translated_network=_ref(rule.mapped_source),
            owning_network=_ref(rule.owning_object),
        )
    if rule.section not in {"manual", "after-auto"}:
        return None
    if rule.destination_mode and (rule.destination_mode != "static"
                                  or not rule.real_destination or not rule.mapped_destination):
        return None
    service_fields = {}
    if symmetric_service:
        svc_ref = _ref(rule.service_operand_1)
        if rule.destination_mode:
            service_fields = {
                "original_destination_service": svc_ref,
                "translated_destination_service": svc_ref,
            }
        else:
            service_fields = {
                "original_source_service": svc_ref,
                "translated_source_service": svc_ref,
            }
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
            counts["unmapped"] += 1
            continue
        before = len(parser.config.nat_rules)
        parser._parse_nat_line(safe, number, owning_object=owner if raw[:1].isspace() else None)
        if len(parser.config.nat_rules) == before:
            counts["unmapped"] += 1
    policy = CiscoFTDNATPolicy(
        name="Archived LINA NAT", source_plane=PLANE, source_context=context,
        source_attributes={"synthetic_container": True, "backup_source_verified": False},
        manual_rules_before_auto=[], auto_rules=[], manual_rules_after_auto=[],
    )
    for rule in parser.config.nat_rules:
        projected = _project(rule, context, member)
        if projected is None:
            counts["unmapped"] += 1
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
