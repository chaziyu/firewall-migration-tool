"""ASA NAT source operands, without effective NAT evaluation."""

from dataclasses import dataclass
import re
from typing import Any

from .references import ASAReferenceIndex


@dataclass(frozen=True, slots=True)
class ASANATRelationship:
    source_context: str | None
    rule: Any
    owning_object: Any = None
    source_interface: Any = None
    destination_interface: Any = None
    real_source: Any = None
    mapped_source: Any = None
    real_destination: Any = None
    mapped_destination: Any = None
    pat_pool: Any = None
    original_service: Any = None
    translated_service: Any = None
    service_operand_1: Any = None
    service_operand_2: Any = None
    access_list: Any = None
    issues: tuple[Any, ...] = ()


@dataclass(frozen=True, slots=True)
class ASANATRelationships:
    rules: tuple[ASANATRelationship, ...] = ()
    issues: tuple[Any, ...] = ()


def build_nat_relationships(config: Any, references: ASAReferenceIndex) -> ASANATRelationships:
    from .references import ASAReferenceIssue, ASAReferenceKind, ASAReferenceStatus
    version = re.match(r"^(\d+)\.(\d+)", getattr(config, "version", None) or "")
    modern_nat = bool(version and tuple(map(int, version.groups())) >= (8, 3))
    rows = []; all_issues = []
    for rule in config.nat_rules:
        context = getattr(rule, "source_context", None); issues = []
        def one(kind, name, field, *, required=False):
            if not name: return None
            result = references.resolve(context, kind, name)
            if result.status is not ASAReferenceStatus.RESOLVED and required:
                issues.append(ASAReferenceIssue(context, kind, rule.name, name, result.status, "Unresolved NAT reference", field))
            return result.target
        def one_of(kinds, name, field):
            results = [references.resolve(context, kind, name) for kind in kinds]
            candidates = [target for result in results for target in result.candidates]
            if len(candidates) == 1:
                return candidates[0]
            kind = next((result.reference_kind for result in results if result.candidates), kinds[-1])
            status = ASAReferenceStatus.AMBIGUOUS if candidates else ASAReferenceStatus.UNRESOLVED
            reason = "Ambiguous NAT reference" if candidates else "Unresolved NAT reference"
            issues.append(ASAReferenceIssue(context, kind, rule.name, name, status, reason, field))
            return None
        def address(name, field):
            if not name or name.lower() in {"interface", "any", "original", "translated"}: return None
            # ASA 8.3+ NAT accepts network objects/groups, not legacy name aliases.
            # Keep aliases in the index for grammars such as network-group members.
            kinds = (ASAReferenceKind.NETWORK_OBJECT, ASAReferenceKind.NETWORK_GROUP)
            if not modern_nat or rule.syntax_family not in {"manual", "object"}:
                kinds += (ASAReferenceKind.NAME_ALIAS,)
            if any(references.resolve(context, kind, name).candidates for kind in kinds):
                return one_of(kinds, name, field)
            try:
                from ipaddress import ip_network
                ip_network(name, strict=False); return None
            except ValueError: pass
            return one_of(kinds, name, field)
        owner = one(ASAReferenceKind.NETWORK_OBJECT, rule.owning_object, "owning-object", required=True)
        source_if = one(ASAReferenceKind.INTERFACE, rule.source_interface, "source-interface", required=True) if rule.source_interface and rule.source_interface.casefold() != "any" else None
        dest_if = one(ASAReferenceKind.INTERFACE, rule.destination_interface, "destination-interface", required=True) if rule.destination_interface and rule.destination_interface.casefold() != "any" else None
        real_s = address(rule.real_source, "real-source"); mapped_s = address(rule.mapped_source, "mapped-source")
        real_d = address(rule.real_destination, "real-destination"); mapped_d = address(rule.mapped_destination, "mapped-destination")
        pat = address(rule.pat_pool, "pat-pool")
        def service(name, field, *, required=True):
            if not name: return None
            kinds = (ASAReferenceKind.SERVICE_OBJECT, ASAReferenceKind.SERVICE_GROUP)
            if not required and not any(references.resolve(context, kind, name).candidates for kind in kinds):
                return None
            return one_of(kinds, name, field)
        object_port_literal = rule.syntax_family == "object" and rule.service_protocol in {"tcp", "udp", "sctp"}
        # Object NAT uses protocol port tokens, even when a service object has the same name.
        original = None if object_port_literal else service(rule.original_service, "original-service")
        translated = None if object_port_literal else service(rule.translated_service, "translated-service")
        operand_1 = service(getattr(rule, "service_operand_1", None), "service-operand-1")
        operand_2 = service(getattr(rule, "service_operand_2", None), "service-operand-2")
        acl = one(ASAReferenceKind.ACL, rule.access_list, "access-list", required=True)
        row = ASANATRelationship(context, rule, owner, source_if, dest_if, real_s, mapped_s, real_d, mapped_d, pat, original, translated, operand_1, operand_2, acl, tuple(issues))
        rows.append(row); all_issues.extend(issues)
    return ASANATRelationships(tuple(rows), tuple(all_issues))
