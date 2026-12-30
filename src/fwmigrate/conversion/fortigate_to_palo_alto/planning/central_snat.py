"""Conservative, ordered FortiOS Central SNAT to PAN-OS NAT planning.

The source rule table is independent of firewall policy NAT flags. Only
explicit mode evidence, IPv4 interface PAT and no-translation are supported.
"""
from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at
from dataclasses import replace
from ipaddress import IPv4Interface
from collections import Counter

from ..models import PANMigrationStatus, PlannedNATRule
from .addresses import address_references
from .interfaces import plan_interfaces
from .snat_precedence import SourceAddressProof


def explicit_central_mode(inventory, vdom):
    records = [r for r in inventory or () if r.source_path == "system settings"
               and (r.vdom or "root") == vdom and r.cli_scope == "vdom"]
    global_controls = any(r.source_path == "system settings" and r.cli_scope != "vdom"
                          and any(c.key in {"central-nat", "ngfw-mode"} for c in r.commands)
                          for r in inventory or ())
    if len(records) != 1 or global_controls:
        return None
    record = records[0]
    # Do not assume omitted defaults, unset or contradictory commands.
    controls = {}
    for field in ("central-nat", "ngfw-mode"):
        commands = [c for c in record.commands if c.key == field]
        if len(commands) != 1 or commands[0].operation != "set" or len(commands[0].values) != 1:
            return None
        controls[field] = commands[0].values[0]
    if controls["ngfw-mode"] != "profile-based":
        return None
    return controls["central-nat"] if controls["central-nat"] in {"enable", "disable"} else None


def _ordered_inventory(rows, inventory, vdom):
    records = [r for r in inventory or () if r.source_path == "firewall central-snat-map"
               and r.cli_scope == "vdom" and (r.vdom or "root") == vdom]
    if any(c.operation not in {"set"} for r in records for c in r.commands):
        return False
    entries = [r for r in records if r.object_name is not None]
    if any(r.start_line_number is None for r in entries):
        return False
    lines = [r.start_line_number for r in entries]
    ids = [row.policy_id for row in rows]
    return (bool(rows) and all(type(i) is int and i > 0 for i in ids)
            and len(set(ids)) == len(ids)
            and len(set(lines)) == len(lines)
            and lines == sorted(lines)
            and [r.object_name for r in entries] == [str(i) for i in ids])


def plan_central_snat(source, options, inventory, scopes, explicit_all):
    if not scopes:
        return []
    result = []
    proof = SourceAddressProof(source)
    planned_interfaces = plan_interfaces(source, options)
    vdoms_by_target = Counter(m.vsys for m in options.vdoms.values() if m.vsys)
    for vdom in sorted(scopes):
        rows = [r for r in source.nat.central_snat_rules if (r.vdom or "root") == vdom]
        mode = explicit_central_mode(inventory, vdom)
        vsys = getattr(options.vdoms.get(vdom), "vsys", None)
        context = []
        if mode != "enable":
            context.append("Central SNAT requires explicit central-nat enable and profile-based source mode.")
        if not _ordered_inventory(rows, inventory, vdom):
            context.append("Central SNAT source inventory order or completeness is unverified.")
        if not vsys or vdoms_by_target[vsys] != 1:
            context.append("Central SNAT requires distinct mapped target VSYS ownership.")
        if any((r.vdom or "root") == vdom for family in ("vips", "vip_groups")
               for r in collection_at(source, (COLLECTION_DOMAINS[family], family))):
            context.append("Central DNAT/VIP and combined translation require joint lookup verification.")
        # For this first subset, direct L3 interfaces must each map to their own
        # target zone, with no explicit FortiGate zone membership or collapse.
        if any((r.vdom or "root") == vdom for r in source.firewall.security_policies):
            context.append("Alternative security policy rulebase requires manual traffic proof.")
        if any((r.vdom or "root") == vdom for r in source.network.zones):
            context.append("Central SNAT with source zone membership requires interface-domain equivalence.")
        mappings = options.interfaces.get(vdom, {})
        zone_counts = Counter(m.target_zone for m in mappings.values() if m.target_zone)
        interface_counts = Counter(m.target_interface for m in mappings.values() if m.target_interface)
        interface_index = {}
        for item in planned_interfaces:
            if (item.source_vdom or "root") == vdom:
                interface_index.setdefault(item.source_name, []).append(item)
        scoped = []
        for index, row in enumerate(rows):
            if row.status == "disable":
                continue
            reasons = list(context)
            if (row.status != "enable" or row.nat not in {"enable", "disable"} or row.type != "ipv4"
                    or row.protocol != 0 or row.raw_extra or row.orig_addr6 or row.dst_addr6 or row.nat_ippool6
                    or row.nat46 not in {None, "disable"} or row.nat64 not in {None, "disable"}
                    or any(value not in {None, "0"} for value in (row.orig_port, row.dst_port, row.nat_port))):
                reasons.append("Central SNAT requires explicit active IPv4 state, unrestricted protocol/ports and supported settings.")
            if row.nat_ippool:
                reasons.append("Central SNAT IP pools require explicit ownership and return-routing verification.")
            if row.nat == "enable" and row.port_preserve != "disable":
                reasons.append("Source-port preservation/allocation differences require manual review.")
            zones, targets = [], []
            for names in (row.srcintf, row.dstintf):
                if not names or len(names) != 1 or names[0] == "any":
                    reasons.append("Central SNAT requires a single explicit ingress and egress interface.")
                    continue
                name = names[0]
                mapping = mappings.get(name)
                matches = interface_index.get(name, ())
                if (mapping is None or not mapping.target_zone or not mapping.target_interface
                        or zone_counts[mapping.target_zone] != 1 or interface_counts[mapping.target_interface] != 1
                        or len(matches) != 1 or matches[0].status is not PANMigrationStatus.SUPPORTED
                        or matches[0].target_name != mapping.target_interface
                        or matches[0].interface_family != "ethernet" or len(matches[0].ipv4_addresses) != 1):
                    reasons.append("Central SNAT interface ownership, zone separation or static address is unverified.")
                    continue
                try:
                    if not int(IPv4Interface(matches[0].ipv4_addresses[0]).ip):
                        raise ValueError
                except (ValueError, TypeError):
                    reasons.append("Central SNAT mapped interface has no verified IPv4 address.")
                    continue
                zones.append(mapping.target_zone)
                targets.append(mapping.target_interface)
            if len(zones) != 2 or len(set(zones)) != 2:
                reasons.append("Central SNAT requires distinct ingress and egress zones.")
            for names in (row.orig_addr, row.dst_addr):
                if (not names or len(names) > 128 or any(proof._resolve(vdom, name, set()) is None for name in names)):
                    reasons.append("Central SNAT address match requires unambiguous static IPv4 objects.")
            translated = row.nat == "enable"
            scoped.append(PlannedNATRule(source_vdom=vdom, source_kind="central_snat",
                source_object_type="nat_rule", source_name=f"Central SNAT {row.policy_id}",
                source_policy_id=row.policy_id, target_vsys=vsys, target_name=f"central-snat-{index+1}-{row.policy_id}",
                status=PANMigrationStatus.MANUAL_REVIEW if reasons else PANMigrationStatus.SUPPORTED,
                warnings=tuple(dict.fromkeys(reasons)), source_translation_type="dynamic-ip-and-port" if translated else None,
                source_interface_address=translated, no_source_translation=row.nat == "disable",
                from_zones=(zones[0],) if len(zones)==2 else (), to_zones=(zones[1],) if len(zones)==2 else (),
                to_interface=targets[1] if len(targets)==2 else None,
                source_addresses=address_references(source, vdom, row.orig_addr or (), explicit_all=explicit_all),
                destination_addresses=address_references(source, vdom, row.dst_addr or (), explicit_all=explicit_all),
                service="any"))
        if not scoped:
            # A mode/empty table marker is deliberately blocked: the absence of
            # an active typed rule does not prove an entire NAT table is complete.
            scoped.append(PlannedNATRule(source_vdom=vdom, source_kind="central_snat",
                source_object_type="nat_rule", source_name="Central NAT mode/table evidence",
                target_vsys=vsys, target_name="central-nat-review",
                status=PANMigrationStatus.MANUAL_REVIEW,
                warnings=tuple(dict.fromkeys((*context, "No verified active Central SNAT rulebase; review source NAT behavior.")))))
        if any(r.status is not PANMigrationStatus.SUPPORTED for r in scoped):
            scoped = [replace(r, status=PANMigrationStatus.MANUAL_REVIEW,
                              warnings=tuple(dict.fromkeys((*r.warnings, "Incomplete Central SNAT rulebase blocks ordered conversion."))))
                      for r in scoped]
        result.extend(scoped)
    return result
