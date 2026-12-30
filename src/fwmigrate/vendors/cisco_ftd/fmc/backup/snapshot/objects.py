"""Project native VMS reusable objects into a separate revision-scoped inventory."""
from collections import Counter, defaultdict
from ipaddress import ip_address, ip_network
import json
import re
from urllib.parse import urlsplit
from uuid import UUID

from ....model import (
    CiscoFTDNetworkAddress, CiscoFTDNetworkGroup, CiscoFTDPortObjectGroup,
    CiscoFTDProtocolPortObject, CiscoFTDReference, CiscoFTDSecurityZone,
)
from ....model.evidence.snapshot import CiscoFTDSnapshotInventory, CiscoFTDSnapshotResource
from ..provenance import backup_source_provenance
from ..mapper import _text

_KINDS = {"Network", "PortObject", "Service", "PortList", "SecurityZone", "URLObject",
          "DNSServerGroupObject", "InterfaceRole", "AAAGroupServer", "AAAServer", "IdentityRealm",
          "NGFWIdentityPolicy", "IntrusionPolicy", "VariableSet", "IDReferrerObject"}
_ID = re.compile(r"[0-9]{1,24}")
_REFS = re.compile(r"[0-9]{1,24}(?:\s*,\s*[0-9]{1,24})*")
_HOST = re.compile(r"(?:\*\.)?(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
                   r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_MAX_OBJECTS = 50_000
_MAX_LINKS = 100_000
# IP protocol numbers from the IANA protocol registry. Keep the native number
# alongside the label. Zero and unknown values remain numeric.
_IP_PROTOCOLS = {"1": "icmp", "6": "tcp", "17": "udp", "58": "icmpv6"}


def _uid(kind, number):
    return f"vms-object:{kind}:{number}"


def _network_literal(node):
    kind = node.findtext("format")
    address, mask = node.findtext("address"), node.findtext("mask")
    if not address or len(address) > 253:
        return None
    try:
        if kind in {"ipv4", "ipv6"} and mask:
            ip = ip_address(address)
            if ip.version != (4 if kind == "ipv4" else 6):
                return None
            net = ip_network(f"{ip}/{mask}", strict=False)
            return ("Host", str(ip)) if net.prefixlen == net.max_prefixlen else ("Network", f"{ip}/{net.prefixlen}")
        if kind == "ipv4range":
            start, end = (ip_address(v.strip()) for v in address.split("-", 1))
            if start.version == end.version == 4 and int(start) <= int(end):
                return "Range", f"{start}-{end}"
        from ..mapper import valid_ftd_hostname

        dns_name = address[2:] if address.startswith("*.") else address
        if (kind == "fqdn" and (_HOST.fullmatch(address) or valid_ftd_hostname(dns_name))
                and re.search(r"[A-Za-z]", dns_name)):
            try:
                ip_address(address)
            except ValueError:
                return "FQDN", address
    except (ValueError, TypeError):
        pass
    return None


def _port(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", value):
        return None
    parts = [int(v) for v in value.split("-")]
    if max(parts) > 65535 or parts[0] > parts[-1]:
        return None
    return value


def _member_ids(node, limit):
    text = (node.findtext("refs") or "").strip()
    if not text:
        return [], 0
    if len(text) > 65536 or not _REFS.fullmatch(text):
        return [], None
    ids = [part.strip() for part in text.split(",")]
    limit = min(4096, limit)
    return ids[:limit], max(0, len(ids) - limit)


def _members(node, kinds, index, projected, limit, *, ids=None):
    if ids is None:
        ids, omitted = _member_ids(node, limit)
    else:
        omitted = max(0, len(ids) - min(4096, limit))
        ids = ids[:min(4096, limit)]
    refs = []
    for number in ids:
        candidates = [(kind, index.get((kind, number), ())) for kind in kinds]
        count = sum(len(items) for _, items in candidates)
        kind, items = next(((kind, items) for kind, items in candidates if items), (kinds[0], ()))
        available = count == 1 and id(items[0]) in projected
        refs.append(CiscoFTDReference(
            source_id=_uid(kind, number) if available else None,
            name=_text(items[0].findtext("name")) if available else None,
            source_type="vms-" + kind, value=number,
            source_attributes={"snapshot_id": number, "status":
                               "RESOLVED" if available else "NOT_PROJECTED" if count == 1
                               else "AMBIGUOUS" if count else "UNRESOLVED"}))
    return refs, omitted


def _service_elements(node, kind):
    elements = node.findall("data/" + ("port-objects" if kind == "PortObject" else "service-elements"))
    rows = []
    for element in elements[:256]:
        row = {}
        for key in ("protocol", "port", "db-src-port-range", "db-dst-port-range", "icmp-msg", "icmp-code"):
            value = element.findtext(key)
            if value and re.fullmatch(r"[-A-Za-z0-9_]{1,40}", value):
                row[key] = value
        rows.append(row)
    return rows, len(elements)


def _service_fields(single):
    number = single.get("protocol")
    if not number or not re.fullmatch(r"[0-9]{1,3}", number) or int(number) > 255:
        number = None
    protocol = _IP_PROTOCOLS.get(number, number)
    if protocol is None:
        name = (single.get("protocol") or "").lower()
        protocol = name if name in _IP_PROTOCOLS.values() else None

    def icmp_value(key):
        value = single.get(key)
        if protocol in {"icmp", "icmpv6"} and value and (
                value == "any" or re.fullmatch(r"[0-9]{1,3}", value) and int(value) <= 255):
            return value
        return None

    return {"protocol": protocol, "port": _port(single.get("port") or single.get("db-dst-port-range")),
            "icmp_type": icmp_value("icmp-msg"), "icmp_code": icmp_value("icmp-code")}, number


def _dns_servers(node):
    """Decode the native JSON list using only explicitly supported fields."""
    raw = node.findtext("data/dns-servers") or ""
    if len(raw) > 65536:
        return [], None
    try:
        values = json.loads(raw)
    except (ValueError, RecursionError):
        return [], None
    if not isinstance(values, list):
        return [], None
    rows = []
    for entry in values[:256]:
        if not isinstance(entry, dict):
            continue
        row = {}
        try:
            address = entry.get("dnsIP")
            if isinstance(address, str):
                row["address"] = str(ip_address(address))
        except ValueError:
            pass
        for key in ("isDiagnosticInterface", "literal"):
            if isinstance(entry.get(key), bool):
                row[key] = entry[key]
        interface = entry.get("dnsInterface")
        if isinstance(interface, str) and _ID.fullmatch(interface):
            row["interface_snapshot_id"] = interface
        if row:
            rows.append(row)
    return rows, len(values) - len(rows)


def _numeric_fields(node, fields):
    return {key: value for key in fields if (value := node.findtext("data/" + key))
            and re.fullmatch(r"-?[0-9]{1,12}", value)}


def add_snapshot_objects(config, root):
    """Keep VMS object identities and links out of the deployment UUID namespace."""
    context = f"archive:{config.source_metadata['archive_id']}/revision:{config.source_metadata['revision']}/vms"
    nodes = [n for n in root.iter("vms-object") if n.findtext("type") in _KINDS
             and _ID.fullmatch(n.get("id") or "")]
    if not nodes:
        return
    index = defaultdict(list)
    for node in nodes:
        index[node.findtext("type"), node.get("id")].append(node)
    projected = {id(node) for node in nodes[:_MAX_OBJECTS]}
    remaining_links = _MAX_LINKS
    omitted_links = 0
    inv = CiscoFTDSnapshotInventory()
    counts = Counter()
    occurrences = Counter()
    for position, node in enumerate(nodes[:_MAX_OBJECTS], 1):
        kind, number = node.findtext("type"), node.get("id")
        key = (kind, number)
        occurrences[key] += 1
        group = {"true": True, "false": False}.get(node.get("group"))
        source_attributes = {"native_type": kind, "snapshot_id": number, "native_group": group,
                             "deployment_verified": False}
        source_attributes.update(backup_source_provenance(
            config,
            source_plane="fmc-backup-vms",
            source_path="vms-reusable-objects/vms-object",
            resource_kind=kind,
            archive_member="snapshot.xml",
            record_position=position,
            occurrence=occurrences[key] if len(index[key]) > 1 else None,
            source_context=context,
        ))
        base = dict(name=_text(node.findtext("name")), source_id=_uid(kind, number),
                    source_plane="fmc-backup-vms", source_context=context,
                    source_attributes=source_attributes)
        counts[kind] += 1
        if kind == "Network":
            elements = node.findall("data/networks")
            literals = [value for e in elements[:256] if (value := _network_literal(e))]
            extra = {"literal_count": len(elements), "unverified_literal_count": len(elements) - len(literals)}
            if group is True or len(literals) > 1:
                members, omitted = _members(node, ("Network",), index, projected, remaining_links) if group else ([], 0)
                remaining_links -= len(members)
                omitted_links += omitted or 0
                inv.network_groups.append(CiscoFTDNetworkGroup(
                    **base, members=members if group else None,
                    literal_members=[CiscoFTDReference(source_type=k, value=v) for k, v in literals] or None,
                    raw_extra={**extra, "omitted_members": omitted}))
            else:
                address_type, value = literals[0] if literals else (None, None)
                inv.network_addresses.append(CiscoFTDNetworkAddress(
                    **base, address_type=address_type, value=value, raw_extra=extra))
        elif kind in {"PortObject", "Service"}:
            if group is True:
                members, omitted = _members(node, ("PortObject", "Service", "PortList"), index, projected, remaining_links)
                remaining_links -= len(members)
                omitted_links += omitted or 0
                inv.port_object_groups.append(CiscoFTDPortObjectGroup(
                    **base, members=members, raw_extra={"omitted_members": omitted}))
                continue
            elements, count = _service_elements(node, kind)
            single = elements[0] if count == 1 else {}
            fields, number = _service_fields(single)
            inv.protocol_port_objects.append(CiscoFTDProtocolPortObject(
                **base, **fields,
                raw_extra={"native_service_elements": elements, "element_count": count,
                           "native_protocol_number": number,
                           "source_port": _port(single.get("db-src-port-range"))}))
        elif kind == "PortList":
            values = node.findall("data/ranges")
            ranges = [value for entry in values[:256] if (value := _port(entry.text))]
            inv.other_objects.append(CiscoFTDSnapshotResource(
                **base, raw_extra={"port_ranges": ranges, "unverified_range_count": len(values) - len(ranges)}))
        elif kind == "SecurityZone":
            interfaces = []
            for entry in node.findall("data/EO/interfaces/device-interface-map-list")[:256]:
                sensor = entry.findtext("sensor_uuid")
                try:
                    sensor = str(UUID(sensor)) if sensor else None
                except ValueError:
                    sensor = None
                entries = entry.findall("interfaces/interface-list/interface_uuid")
                omitted_links += max(0, len(entries) - 256)
                for interface in entries[:256]:
                    try:
                        uid = str(UUID(interface.text))
                    except (ValueError, TypeError, AttributeError):
                        continue
                    if remaining_links:
                        interfaces.append(CiscoFTDReference(value=uid, source_type="vms-interface",
                            source_attributes={"sensor_uuid": sensor, "status": "UNVERIFIED"}))
                        remaining_links -= 1
                    else:
                        omitted_links += 1
            inv.security_zones.append(CiscoFTDSecurityZone(**base, interfaces=interfaces))
        elif kind == "URLObject":
            urls = []
            values = node.findall("data/url-list")
            for entry in values[:256]:
                value = entry.text or ""
                try:
                    url = urlsplit(value if "://" in value else "https://" + value)
                    if (url.scheme in {"http", "https"} and url.hostname and not url.username
                            and not url.password and not url.query and not url.fragment
                            and re.fullmatch(r"[A-Za-z0-9.*_:/-]{1,1024}", value)):
                        urls.append(value)
                except ValueError:
                    pass
            inv.other_objects.append(CiscoFTDSnapshotResource(
                **base, raw_extra={"urls": urls, "unverified_url_count": len(values) - len(urls)}))
        elif kind == "DNSServerGroupObject":
            servers, omitted = _dns_servers(node)
            details = _numeric_fields(node, ("retries", "timeout"))
            details.update(dns_servers=servers, unverified_server_count=omitted)
            inv.other_objects.append(CiscoFTDSnapshotResource(**base, raw_extra=details))
        elif kind == "InterfaceRole":
            patterns = {}
            for field in ("patterns", "device-patterns"):
                values = node.findall("data/" + field)
                patterns[field] = [e.text for e in values[:256] if e.text and
                                   re.fullmatch(r"[A-Za-z0-9_.*?/: -]{1,128}", e.text)]
                patterns[field + "_unverified_count"] = len(values) - len(patterns[field])
            inv.other_objects.append(CiscoFTDSnapshotResource(**base, raw_extra=patterns))
        elif kind == "AAAGroupServer":
            ids = [e.text for e in node.findall("data/refs") if e.text and _ID.fullmatch(e.text)]
            members, omitted = _members(node, ("AAAServer",), index, projected, remaining_links, ids=ids)
            remaining_links -= len(members)
            omitted_links += omitted or 0
            details = _numeric_fields(node, ("group-accounting-mode", "reactivation-mode", "protocol"))
            inv.other_objects.append(CiscoFTDSnapshotResource(
                **base, members=members, raw_extra={**details, "omitted_members": omitted}))
        elif kind == "AAAServer":
            details = _numeric_fields(node, ("host-flag", "ldap-server-type", "ldap-scope",
                                            "acl-netmask-convert-type", "protocol"))
            host = node.findtext("data/host-name")
            if host and len(host) <= 253:
                try:
                    details["host"] = str(ip_address(host))
                except ValueError:
                    from ..mapper import valid_ftd_hostname

                    if valid_ftd_hostname(host) and re.search(r"[A-Za-z]", host):
                        details["host"] = host
            inv.other_objects.append(CiscoFTDSnapshotResource(**base, raw_extra=details))
        elif kind == "IdentityRealm":
            # Do not retain directory credentials or individual local users.
            details = {"directory_entry_count": len(node.findall("data/EO/directory_configurations-list")),
                       "local_user_list_present": node.find("data/EO/local-realm-users-list") is not None}
            inv.other_objects.append(CiscoFTDSnapshotResource(**base, raw_extra=details))
        elif kind in {"NGFWIdentityPolicy", "IntrusionPolicy", "VariableSet", "IDReferrerObject"}:
            details = {}
            for path in ("data/uuid", "data/EO/uuid"):
                try:
                    value = node.findtext(path)
                    if value:
                        details["native_uuid"] = str(UUID(value))
                except ValueError:
                    pass
            referrer_type = node.findtext("data/referrer-type")
            if referrer_type and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", referrer_type):
                details["referrer_type"] = referrer_type
            inv.other_objects.append(CiscoFTDSnapshotResource(**base, raw_extra=details))
    config.snapshot_inventory = inv
    config.source_metadata["vms_object_counts"] = dict(counts)
    config.source_metadata["vms_object_limits"] = {
        "omitted_objects": max(0, len(nodes) - _MAX_OBJECTS),
        "projected_links": _MAX_LINKS - remaining_links,
        "omitted_links": omitted_links,
    }
