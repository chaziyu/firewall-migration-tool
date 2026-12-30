"""Typed, separate LINA object evidence using the ASA object parser."""
from __future__ import annotations

import re
from collections import Counter, defaultdict, deque
from ipaddress import IPv4Address
from fwmigrate.vendors.cisco_asa.parser import CiscoASAParser
from .mapper import valid_ftd_hostname
from .metadata import safe_backup_description as _safe_description
from .provenance import lina_source_provenance
from ...model import (CiscoFTDNetworkAddress, CiscoFTDNetworkGroup, CiscoFTDPortObjectGroup,
                      CiscoFTDProtocolPortObject, CiscoFTDReference)

_TOKEN = r"[A-Za-z0-9_.:/@+-]{1,256}"
_HEADER = re.compile(r"(object|object-group) (network|service) (" + _TOKEN + r")(?: (?:tcp|udp|tcp-udp))?", re.I)
_CHILD = re.compile(r"(?:host|subnet|range|fqdn|service|network-object|service-object|port-object|group-object)"
                    r"(?: " + _TOKEN + r"){1,12}", re.I)
_FTD_FQDN = re.compile(r"fqdn (?:(v4|v6) )?(\S+) id ([0-9]+)", re.I)
_DESCRIPTION_LIMIT = 32


def _description_evidence(blocks, counts):
    occurrences = []
    for block in blocks:
        occurrences.extend(block.get("descriptions", ())[:_DESCRIPTION_LIMIT - len(occurrences)])
        if len(occurrences) == _DESCRIPTION_LIMIT:
            break
    total = sum(block.get("description_count", 0) for block in blocks)
    if not total:
        return None, None
    safe = [value for _, value in occurrences if value is not None]
    conflict = any(value != safe[0] for value in safe[1:]) if safe else False
    truncated = len(occurrences) < total
    suppressed = total - len(safe) - (total - len(occurrences))
    counts["description_suppressed"] += suppressed
    counts["description_truncated"] += total - len(occurrences)
    if conflict or truncated or suppressed:
        counts["description_conflicting" if conflict else "description_suppressed"] += len(safe)
        value = None
    else:
        value = safe[0] if safe else None
        if safe:
            counts["description_retained"] += 1
            counts["description_duplicate"] += len(safe) - 1
    return value, {"lines": [number for number, _ in occurrences], "count": total,
                   "status": "CONFLICT" if conflict else "TRUNCATED" if truncated else
                   "RETAINED" if value is not None else "SUPPRESSED"}


def _fqdn_evidence(value, identifier, number):
    attrs = {"fqdn_id": identifier, "fqdn_line_number": number}
    if not valid_ftd_hostname(value):
        # Some archived FQDN commands explicitly carry a numeric IPv4
        # operand. Preserve the declared type without claiming DNS validity.
        try:
            IPv4Address(value)
        except ValueError:
            return None
        attrs["fqdn_reference_unverified"] = True
    return attrs


def _id(kind, name):
    return f"lina:{kind}:{name}"


def add_lina_objects(config, text, member):
    lines, blocks = [], defaultdict(list)
    description_total = 0
    current = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not raw[:1].isspace():
            if line.lower() == "description" or line.lower().startswith("description "):
                description_total += 1
            match = _HEADER.fullmatch(line)
            current = None
            if match:
                key = (match[1].lower(), match[2].lower(), match[3])
                current = {"line": number, "children": [], "omitted": 0}
                current["network_object"] = key[:2] == ("object", "network")
                current["network_group"] = key[:2] == ("object-group", "network")
                blocks[key].append(current)
                lines.append(line)
        elif line and (line.lower() == "description" or line.lower().startswith("description ")):
            description_total += 1
            if current is not None and (current["network_object"] or current["network_group"]):
                current["description_count"] = current.get("description_count", 0) + 1
                entries = current.setdefault("descriptions", [])
                if len(entries) < _DESCRIPTION_LIMIT:
                    entries.append((number, _safe_description(line[len("description"):].strip())))
        elif current is not None and line:
            if _CHILD.fullmatch(line):
                current["children"].append((line, number))
                match = _FTD_FQDN.fullmatch(line) if current["network_object"] else None
                if match and (attrs := _fqdn_evidence(match[2], match[3], number)):
                    current["fqdn"] = attrs
                    line = line.rsplit(" ", 2)[0]
                lines.append(" " + line)
            elif line.lower().startswith("nat "):
                current["nat"] = True
            elif not line.lower().startswith("description "):
                current["omitted"] += 1
    if not lines:
        if description_total:
            config.source_metadata["lina_object_evidence"] = {
                "description_occurrences": description_total, "description_unbound": description_total}
        return 0
    parsed = CiscoASAParser("\n".join(lines)).parse_raw()
    counts, rejected = Counter(), []
    positions = Counter()
    totals = Counter()
    original_count = sum(map(len, blocks.values()))
    for (_, kind, name), entries in blocks.items():
        totals[(kind, name)] += len(entries)

    def base(item, kind, header):
        key = (header, kind, item.name)
        index = positions[key]
        positions[key] += 1
        if not item.name or index >= len(blocks.get(key, ())):
            counts["unlocated_definition"] += 1
            return None, None
        block = blocks[key][index]
        alias = _id(kind, item.name)
        if block.get("fqdn") and len(block["children"]) != 1:
            block["omitted"] += 1
        duplicate = totals[(kind, item.name)] > 1
        if duplicate:
            counts["duplicate_definition"] += 1
        if header == "object" and (item.requires_manual_review or block["omitted"]
                                   or kind == "network" and not (item.type and item.value)):
            reason = "unsupported_definition"
            counts[reason] += 1
            invalid = item.source_attributes.get("invalid_definitions", [])
            if any(isinstance(line, str) and line.casefold().startswith("fqdn ") for line in invalid):
                detail = "unsupported_fqdn_grammar"
            elif item.source_attributes.get("conflicting_definitions"):
                detail = "conflicting_definitions"
            elif block["omitted"]:
                detail = "omitted_child_syntax"
            else:
                detail = "untyped_or_invalid_definition"
            counts[detail] += 1
            rejected.append({"reference_id": alias, "kind": kind, "line": block["line"], "reason": detail})
            return None, block
        partial = bool(block["omitted"] or item.requires_manual_review)
        if partial:
            counts["partial_group"] += 1
        line_end = max([block["line"], *(number for _, number in block["children"])])
        attributes = {"backup_member": member, "backup_source_verified": False,
                      "source_line_number": block["line"], "lina_reference_id": alias,
                      "omitted_child_count": block["omitted"], "definition_complete": not partial}
        attributes.update(lina_source_provenance(
            config,
            member=member,
            source_path="lina/objects",
            resource_kind=f"lina-{kind}",
            line_start=block["line"],
            line_end=line_end,
        ))
        return dict(name=item.name, source_id=f"{alias}#line:{block['line']}" if duplicate else alias,
                    source_plane="fmc-backup-lina",
                    source_context=f"archive:{config.source_metadata.get('archive_id')}/revision:{config.source_metadata.get('revision')}",
                    source_attributes=attributes), block

    def references(block, entries, kind):
        locations = defaultdict(deque)
        for line, number in block["children"]:
            locations[line].append(number)
        refs, literals = [], []
        for entry in entries:
            numbers = locations.get(entry.raw)
            number = numbers.popleft() if numbers else None
            attrs = {"source_line_number": number, "backup_member": member}
            if entry.type in {"network_object", "network_group", "service_object", "service_group"} and entry.value:
                refs.append(CiscoFTDReference(source_id=_id(kind, entry.value), source_type="lina-name",
                                              source_attributes=attrs))
            elif entry.type in {"host", "subnet", "range", "inline_network", "fqdn"} and entry.value:
                literals.append(CiscoFTDReference(value=entry.value, source_type=entry.type, source_attributes=attrs))
            elif entry.type in {"inline_service", "port_object"}:
                port = entry.destination
                value = {"protocol": entry.protocol, "destination": port.raw if port else None}
                if entry.source:
                    value["source"] = entry.source.raw
                if entry.icmp_type is not None:
                    value["icmp_type"] = entry.icmp_type
                if entry.icmp_code is not None:
                    value["icmp_code"] = entry.icmp_code
                literals.append(CiscoFTDReference(value=value, source_type=entry.type, source_attributes=attrs))
            else:
                counts["unmapped_member"] += 1
        remaining = sorted(number for numbers in locations.values() for number in numbers)
        if remaining:
            block["unparsed_member_lines"] = remaining
            counts["unparsed_member"] += len(remaining)
        return refs, literals

    # NAT may reopen an object without restating its address. Keep those
    # source lines, but only count actual definitions for alias resolution.
    reopenings = {}
    for (header, kind, name), entries in blocks.items():
        if (header, kind) == ("object", "network") and len(entries) > 1:
            numbers = [entry["line"] for entry in entries
                       if entry.get("nat") and not entry["children"] and not entry["omitted"]]
            if 0 < len(numbers) < len(entries):
                reopenings[name] = numbers
                totals[(kind, name)] -= len(numbers)

    definitions = {}
    description_blocks = []
    for item in parsed.network_objects:
        key = ("object", "network", item.name)
        if (item.name in reopenings and positions[key] < len(blocks[key])
                and blocks[key][positions[key]]["line"] in reopenings[item.name]):
            positions[key] += 1
            continue
        b, block = base(item, "network", "object")
        if b and item.value and item.type in {"host", "subnet", "range", "fqdn"}:
            attrs = b["source_attributes"]
            attrs.update(block.get("fqdn", {}))
            if reopenings.get(item.name):
                attrs["nat_reopening_lines"] = reopenings[item.name]
            signature = (item.name, item.type, item.value, item.address_family, attrs.get("fqdn_id"))
            if signature in definitions:
                previous, previous_blocks = definitions[signature]
                previous.source_attributes.setdefault("duplicate_source_lines", []).append(block["line"])
                previous_blocks.append(block)
                counts["identical_definition"] += 1
                continue
            config.network_addresses.append(CiscoFTDNetworkAddress(
                **b, value=item.value, address_type={"host": "Host", "subnet": "Network", "range": "Range", "fqdn": "FQDN"}[item.type],
                address_family=item.address_family, explicit_fields=["value"]))
            pair = (config.network_addresses[-1], [block])
            definitions[signature] = pair
            description_blocks.append(pair)
            counts["network_objects"] += 1
    for item in parsed.network_groups:
        b, block = base(item, "network", "object-group")
        if b:
            refs, literals = references(block, item.member_entries, "network")
            if block.get("unparsed_member_lines"):
                b["source_attributes"].update(definition_complete=False,
                                              unparsed_member_lines=block["unparsed_member_lines"])
            config.network_groups.append(CiscoFTDNetworkGroup(**b, members=refs, literal_members=literals))
            description_blocks.append((config.network_groups[-1], [block]))
            counts["network_groups"] += 1
    for item in parsed.service_objects:
        b, block = base(item, "service", "object")
        if not b or len(item.ports) != 1:
            if b:
                rejected.append({"reference_id": _id("service", item.name), "kind": "service",
                                 "line": block["line"], "reason": "unsupported_service_shape"})
                counts["unsupported_service_shape"] += 1
            continue
        port = item.ports[0]
        destination = port.destination
        b["source_attributes"].update(source_port=port.source.raw if port.source else None,
                                      destination_port=destination.raw if destination else None)
        config.protocol_port_objects.append(CiscoFTDProtocolPortObject(
            **b, protocol=port.protocol, port=destination.raw if destination else None,
            icmp_type=port.icmp_type, icmp_code=port.icmp_code))
        counts["service_objects"] += 1
    for item in parsed.service_groups:
        b, block = base(item, "service", "object-group")
        if b:
            refs, literals = references(block, item.member_entries, "service")
            if block.get("unparsed_member_lines"):
                b["source_attributes"].update(definition_complete=False,
                                              unparsed_member_lines=block["unparsed_member_lines"])
            # Inline service clauses remain explicit group evidence, separate from named objects.
            config.port_object_groups.append(CiscoFTDPortObjectGroup(
                **{**b, "raw_extra": {"inline_service_members": [ref.model_dump(exclude_none=True) for ref in literals]}},
                members=refs))
            counts["service_groups"] += 1
            counts["inline_service_members"] += len(literals)
    bound = 0
    for item, entries in description_blocks:
        value, evidence = _description_evidence(entries, counts)
        if evidence:
            bound += evidence["count"]
            item.description = value
            item.source_attributes["lina_description_evidence"] = evidence
            if value is not None and "description" not in item.explicit_fields:
                item.explicit_fields.append("description")
    counts["description_occurrences"] = description_total
    counts["description_unbound"] = description_total - bound
    config.source_metadata["lina_object_evidence"] = dict(counts)
    config.source_metadata["lina_unmapped_definitions"] = rejected
    return original_count
