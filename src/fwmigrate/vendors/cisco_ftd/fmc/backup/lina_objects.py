"""Typed, separate LINA object evidence using the ASA object parser."""
from __future__ import annotations

import re
from collections import Counter

from fwmigrate.vendors.cisco_asa.parser import CiscoASAParser
from ...model import (CiscoFTDNetworkAddress, CiscoFTDNetworkGroup, CiscoFTDPortObjectGroup,
                      CiscoFTDProtocolPortObject, CiscoFTDReference)

_TOKEN = r"[A-Za-z0-9_.:/@+-]{1,256}"
_HEADER = re.compile(r"object(?:-group)? (?:network|service) " + _TOKEN + r"(?: (?:tcp|udp|tcp-udp))?", re.I)
_CHILD = re.compile(r"(?:host|subnet|range|fqdn|service|network-object|service-object|port-object|group-object)"
                    r"(?: " + _TOKEN + r"){1,12}", re.I)


def _id(kind, name):
    return f"lina:{kind}:{name}"


def add_lina_objects(config, text, member):
    lines, offsets, headers = [], [], {}
    active = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not raw[:1].isspace():
            active = bool(_HEADER.fullmatch(line))
            if active:
                parts = line.split()
                headers.setdefault((parts[1].casefold(), parts[2].casefold()), []).append(number)
                lines.append(line)
                offsets.append(number)
        elif active and _CHILD.fullmatch(line):
            lines.append(" " + line)
            offsets.append(number)
    if not lines:
        return
    parsed = CiscoASAParser("\n".join(lines)).parse_raw()
    counts = Counter()
    existing = {
        "network": {x.name.casefold() for x in (*config.network_addresses, *config.network_groups) if x.name},
        "service": {x.name.casefold() for x in (*config.protocol_port_objects, *config.port_object_groups) if x.name},
    }

    def base(item, kind, header_kind):
        if not item.name or len(headers.get((header_kind, item.name.casefold()), [])) != 1:
            return None
        if item.name.casefold() in existing[kind]:
            counts["same_name_unverified"] += 1
            return None
        if item.requires_manual_review:
            counts["unsupported_definition"] += 1
            return None
        return dict(name=item.name, source_id=_id(kind, item.name), source_plane="fmc-backup-lina",
                    source_context=config.source_metadata.get("archive_id") and
                    f"archive:{config.source_metadata['archive_id']}/revision:{config.source_metadata['revision']}",
                    source_attributes={"backup_member": member, "backup_source_verified": False,
                                       "source_line_number": headers[(header_kind, item.name.casefold())][0]})

    for item in parsed.network_objects:
        b = base(item, "network", "network")
        if b and item.value and item.type in {"host", "subnet", "range", "fqdn"}:
            config.network_addresses.append(CiscoFTDNetworkAddress(
                **b, value=item.value, address_type={"host": "Host", "subnet": "Network", "range": "Range", "fqdn": "FQDN"}[item.type],
                address_family=item.address_family, explicit_fields=["value"]))
            counts["network_objects"] += 1
    for item in parsed.network_groups:
        b = base(item, "network", "network")
        if not b:
            continue
        refs, literals = [], []
        for entry in item.member_entries:
            if entry.type in {"network_object", "network_group"} and entry.value:
                refs.append(CiscoFTDReference(source_id=_id("network", entry.value), source_type="lina-name"))
            elif entry.type in {"host", "subnet", "range"} and entry.value:
                literals.append(CiscoFTDReference(value=entry.value, source_type=entry.type))
        config.network_groups.append(CiscoFTDNetworkGroup(**b, members=refs, literal_members=literals))
        counts["network_groups"] += 1
    for item in parsed.service_objects:
        b = base(item, "service", "service")
        if not b or len(item.ports) != 1:
            continue
        port = item.ports[0]
        destination = port.destination
        value = destination.raw if destination else None
        config.protocol_port_objects.append(CiscoFTDProtocolPortObject(
            **b, protocol=port.protocol, port=value, icmp_type=port.icmp_type, icmp_code=port.icmp_code))
        counts["service_objects"] += 1
    for item in parsed.service_groups:
        b = base(item, "service", "service")
        if not b:
            continue
        refs = [CiscoFTDReference(source_id=_id("service", entry.value), source_type="lina-name")
                for entry in item.member_entries if entry.type in {"service_object", "service_group"} and entry.value]
        config.port_object_groups.append(CiscoFTDPortObjectGroup(**b, members=refs))
        counts["service_groups"] += 1
        if item.service_objects:
            counts["inline_service_members_unmapped"] += len(item.service_objects)
    config.source_metadata["lina_object_evidence"] = dict(counts)
