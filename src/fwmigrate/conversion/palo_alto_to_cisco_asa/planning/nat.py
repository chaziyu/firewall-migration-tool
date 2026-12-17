"""Ordered, bounded source PAT to ASA Section 1 manual NAT."""
from dataclasses import replace
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Interface

from .source_scope import identity, in_scope
from .egress_zone import prove_egress_zone
from ..models import ASAPlanItem
from fwmigrate.vendors.palo_alto.source_model import pan_scope_identity


def _no_translation(rule):
    return (rule.source_translation is None and rule.destination_translation is None
            and rule.dynamic_destination_translation is None
            and not ({"source_translation", "destination_translation", "dynamic_destination_translation"} & rule.explicit_fields))


def _prefix_object(names, objects):
    if not names or len(names) != 1 or names == ["any"]:
        raise ValueError("NAT_REQUIRES_SINGLE_NAMED_IPV4_PREFIX")
    matches = [row for row in objects if row.source_name == names[0] and row.family in {"address", "address_group"}]
    if len(matches) != 1 or matches[0].blockers or matches[0].family != "address":
        raise ValueError("NAT_ADDRESS_REFERENCE_UNRESOLVED")
    if dict(matches[0].settings).get("address_type") != "prefix":
        raise ValueError("NAT_REQUIRES_SINGLE_NAMED_IPV4_PREFIX")
    return matches[0]


def plan_nat(source, selected, options=None, objects=(), interfaces=None, memberships=None, routes=(), complete=False):
    interfaces, memberships = interfaces or {}, memberships or {}
    rules = sorted((row for row in source.nat_rules if in_scope(row, selected)),
                   key=lambda row: row.source_order if row.source_order is not None else 10**9)
    active = [row for row in rules if row.disabled != "yes"]
    all_no_nat = all(_no_translation(row) for row in active)
    order_known = all(row.source_order is not None for row in active) and len({row.source_order for row in active}) == len(active)
    items, previous = [], None
    allowed = {"name", "from_zones", "to_zones", "source", "destination", "service", "disabled",
               "source_translation", "nat_type", "description", "tags", "group_tag"}
    for order, rule in enumerate(rules):
        disabled = rule.disabled == "yes"
        family = "inactive_nat" if disabled else "nat"
        key = identity(rule, family)
        name = "pan-nat-" + sha256(key.encode()).hexdigest()[:16]
        blockers, deps, commands = [], [], []
        if disabled:
            blockers.append("SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED")
        else:
            if (not options or not options.new_target_confirmed or not complete or not order_known
                    or rule.disabled != "no" or rule.rulebase_position not in {None, "local"}
                    or rule.nat_type not in {None, "ipv4"} or rule.service != "any" or rule.raw_extra
                    or set(rule.explicit_fields) - allowed or rule.destination_translation is not None
                    or rule.dynamic_destination_translation is not None or rule.to_interface
                    or rule.active_active_device_binding):
                blockers.append("ACTIVE_OR_UNKNOWN_NAT_UNSUPPORTED")
            if previous:
                deps.append(previous)
            try:
                if _no_translation(rule):
                    if not all_no_nat:
                        raise ValueError("MIXED_IDENTITY_AND_TRANSLATED_NAT_REQUIRES_REVERSE_FLOW_PROOF")
                    if not all((rule.from_zones, rule.to_zones, rule.source, rule.destination)):
                        raise ValueError("NAT_MATCH_NOT_EXPLICIT")
                    # An entirely untranslated rulebase on an empty target needs no NAT commands.
                else:
                    tr = rule.source_translation
                    if (tr is None or tr.translation_type != "dynamic-ip-and-port" or tr.raw_extra
                            or not tr.interface or tr.translated_addresses or not tr.ip):
                        raise ValueError("NAT_ONLY_EXPLICIT_INTERFACE_PAT_SUPPORTED")
                    if not rule.from_zones or len(rule.from_zones) != 1 or not rule.to_zones or len(rule.to_zones) != 1:
                        raise ValueError("NAT_REQUIRES_ONE_EXPLICIT_ZONE_PAIR")
                    frm, to = rule.from_zones[0], rule.to_zones[0]
                    incoming = [row for n, row in interfaces.items() if memberships.get(n) == [frm]]
                    outgoing = [row for n, row in interfaces.items() if memberships.get(n) == [to]]
                    if (frm == to or "any" in (frm, to) or len(incoming) != 1 or len(outgoing) != 1
                            or interfaces.get(tr.interface) != outgoing[0] or incoming[0].blockers or outgoing[0].blockers):
                        raise ValueError("NAT_REQUIRES_UNIQUE_MAPPED_INGRESS_AND_EGRESS")
                    src, dst = _prefix_object(rule.source, objects), _prefix_object(rule.destination, objects)
                    in_values, out_values = dict(incoming[0].settings), dict(outgoing[0].settings)
                    if IPv4Interface(out_values["address"]).ip != IPv4Address(tr.ip):
                        raise ValueError("NAT_TRANSLATED_INTERFACE_IP_MISMATCH")
                    if prove_egress_zone(dict(dst.settings)["value"], routes, routing_complete=complete) != to:
                        raise ValueError("NAT_DESTINATION_EGRESS_NOT_PROVEN")
                    deps.extend((incoming[0].key, outgoing[0].key, src.key, dst.key))
                    commands.append(f"nat ({in_values['nameif']},{out_values['nameif']}) source dynamic {src.target_name} interface destination static {dst.target_name} {dst.target_name}")
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                blockers.append(str(exc) or "ACTIVE_OR_UNKNOWN_NAT_UNSUPPORTED")
            previous = key
        items.append(ASAPlanItem(key, family, pan_scope_identity(rule.scope), "nat", rule.name or "(unnamed)",
            rule.source_path, name, (("commands", tuple(commands)),), tuple(dict.fromkeys(deps)),
            tuple(dict.fromkeys(blockers)), order))
    blocked = any(row.blockers for row in items if row.family == "nat")
    if blocked:
        items = [replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "ACTIVE_OR_UNKNOWN_NAT_BLOCKS_TRAFFIC_UNIT"))))
                 if row.family == "nat" else row for row in items]
    return items, blocked
