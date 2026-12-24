"""Bounded candidate interface attributes from native object definitions.

Only a direct network_objects entry with its own admin identity and explicit
interfaces branch is considered. Native revisions are not verified; evidence
never changes the primary management interface or creates a new interface.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import ipaddress
import re

from .backup_fwset import FWSETParseError, parse_fwset

MAX_NATIVE_INTERFACE_RECORDS = 8192
_MAX_MEMBER_RECORDS = 2048
_MAX_OBJECT_BYTES = 256 * 1024
_SECTION = re.compile(rb"^([ \t]*):network_objects[ \t]*\([ \t]*\r?$", re.I)
_ENTRY = re.compile(rb"^([ \t]*):[^ \t()]*[ \t]*\(", re.I)
_CLOSE = re.compile(rb"^[ \t]*\)[ \t]*\r?$")
_INTERFACES = re.compile(rb"(?im)^[ \t]*:interfaces[ \t]*\(")
_ATTRIBUTES = re.compile(rb"(?im)^[ \t]*:(?:mtu|vlan_id|macaddress|parentinterfacename|interface_type|vpn_trusted|vpntrusted|linkduplex|linkspeed)[ \t]*\(")
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.I)
_NAME = re.compile(r"[A-Za-z0-9_.:/@+-]{1,128}")
_MAC = re.compile(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
_GATEWAY_TYPES = frozenset({
    "gateway", "gateway_ckp", "gateway_plain", "simple_gateway", "gateway_cluster",
    "simple_cluster", "vsx_cluster", "cluster_member", "checkpoint_host",
    "interoperable_device", "externally_managed",
})


def _mapping(value):
    """Case-insensitive keys, rejecting case collisions instead of choosing."""
    if not isinstance(value, dict):
        return {}
    result = {}
    for key, item in value.items():
        normalized = key.lower()
        if normalized in result:
            return {}
        result[normalized] = item
    return result


def _uid(value):
    if isinstance(value, str):
        value = value.removeprefix("{").removesuffix("}")
        if _UUID.fullmatch(value):
            return value.lower()
    return None


def _name(value):
    return value if isinstance(value, str) and _NAME.fullmatch(value) else None


def _integer(value, minimum, maximum):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,6}", value):
        number = int(value)
        if minimum <= number <= maximum:
            return number
    return None


def _boolean(value):
    if isinstance(value, str):
        return {"true": True, "false": False, "t": True, "f": False}.get(value.lower())
    return None


def _address(value):
    if isinstance(value, str):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    return None


def _interface_entries(value):
    # Anonymous or named direct entries only. Do not recursively walk nested
    # topology, VPN or reference objects looking for coincidental interface names.
    if isinstance(value, list):
        for entry in value:
            if isinstance(entry, dict):
                yield _mapping(entry)
    elif isinstance(value, dict):
        value = _mapping(value)
        if any(key in value for key in ("officialname", "interface_name", "name")):
            yield value
        else:
            for key, entry in value.items():
                if key in {"admininfo", "_type"}:
                    continue
                if isinstance(entry, dict):
                    yield _mapping(entry)
                elif isinstance(entry, list):
                    for item in entry:
                        if isinstance(item, dict):
                            yield _mapping(item)


_GATEWAY_MARKER = re.compile(
    rb'(?im)^[ \t]*:type[ \t]*\([ \t]*"?(?:' +
    b"|".join(name.encode("ascii") for name in sorted(_GATEWAY_TYPES)) +
    rb')"?[ \t]*\)[ \t]*\r?$'
)


def _candidate_rows(raw):
    if not _GATEWAY_MARKER.search(raw) or not _INTERFACES.search(raw) or not _ATTRIBUTES.search(raw):
        return
    # Strip the entry's leading colon, not the enclosing parentheses. The
    # existing bounded parser proves balance and direct field ownership.
    first, _, rest = raw.partition(b"\n")
    opening = first.find(b"(")
    if opening < 0:
        return
    try:
        obj = _mapping(parse_fwset((first[opening:] + b"\n" + rest).decode("utf-8")))
    except (FWSETParseError, UnicodeError):
        return
    admin = _mapping(obj.get("admininfo"))
    uid, domain = _uid(admin.get("chkpf_uid")), _uid(admin.get("ngmdomain"))
    kind = obj.get("type")
    if not uid or not domain or not isinstance(kind, str) or kind.lower() not in _GATEWAY_TYPES:
        return
    for interface in _interface_entries(obj.get("interfaces")):
        name = _name(interface.get("officialname") or interface.get("interface_name") or interface.get("name"))
        if not name:
            continue
        attributes = {}
        for key, minimum, maximum in (("mtu", 1, 65535), ("vlan_id", 0, 4094)):
            if (value := _integer(interface.get(key), minimum, maximum)) is not None:
                attributes[key] = value
        mac = interface.get("macaddress")
        if isinstance(mac, str) and _MAC.fullmatch(mac):
            attributes["macaddress"] = mac.lower().replace("-", ":")
        for key in ("parentinterfacename", "interface_type", "linkduplex", "linkspeed"):
            if value := _name(interface.get(key)):
                attributes[key] = value
        for key in ("vpn_trusted", "vpntrusted"):
            if (value := _boolean(interface.get(key))) is not None:
                attributes[key] = value
        if attributes:
            yield (domain, uid, name), {
                "attributes": attributes,
                "ipv4": _address(interface.get("ipaddr")),
                "ipv6": _address(interface.get("ipaddr6")),
            }


class NativeInterfaceScanner:
    """Stream direct object entries; buffer at most one size-limited entry."""

    def __init__(self, budget):
        self.budget = min(budget, _MAX_MEMBER_RECORDS)
        self.rows = {}
        self.skips = Counter()
        self.section = None
        self.entry = None
        self.entry_indent = None
        self.buffer = None
        self.overflow = False

    def invalidate(self):
        self.section = self.entry = self.entry_indent = self.buffer = None
        self.overflow = False
        self.skips["interface-structure-interrupted"] += 1

    def _finish(self):
        if self.buffer is not None and not self.overflow:
            for key, row in _candidate_rows(self.buffer):
                if key in self.rows:
                    self.rows[key] = None
                    self.skips["duplicate-native-interface-identity"] += 1
                elif len(self.rows) < self.budget:
                    self.rows[key] = row
                else:
                    # An incomplete member cannot prove agreement across copies.
                    self.rows = None
                    self.skips["interface-record-limit"] += 1
                    break
        self.buffer = None
        self.overflow = False

    def consume(self, lines):
        if self.rows is None:
            return
        if self.section is None and b":network_objects" not in b"\n".join(lines).lower():
            return
        for line in lines:
            if self.rows is None:
                return
            if self.section is None:
                if b"network_objects" in line.lower() and (match := _SECTION.fullmatch(line)):
                    self.section = match[1]
                continue
            if line.startswith(b")", len(self.section)) and _CLOSE.fullmatch(line):
                if self.buffer is not None:
                    self.invalidate()
                    self.rows = None
                    return
                self.section = self.entry = self.entry_indent = None
                continue
            if self.entry is None:
                match = _ENTRY.match(line)
                if (match and match[1].startswith(self.section) and len(match[1]) > len(self.section)
                        and (self.entry_indent is None or match[1] == self.entry_indent)):
                    self.entry = self.entry_indent = match[1]
                    self.buffer = bytearray()
                else:
                    continue
            elif line.startswith(b":", len(self.entry)) and line.startswith(self.entry):
                # A new sibling before the explicit close is malformed.
                # Do not use this incomplete member to corroborate evidence.
                self.invalidate()
                self.rows = None
                return
            if self.buffer is None:
                continue
            if not self.overflow:
                if len(self.buffer) + len(line) + 1 > _MAX_OBJECT_BYTES:
                    self.buffer.clear()
                    self.overflow = True
                    self.skips["interface-object-size-limit"] += 1
                else:
                    self.buffer.extend(line)
                    self.buffer.extend(b"\n")
            if line.startswith(self.entry + b")") and _CLOSE.fullmatch(line):
                self._finish()
                self.entry = None

    def finish(self):
        if self.section is not None or self.buffer is not None:
            self.invalidate()
            self.rows = None


def reconcile_native_interfaces(responses, members):
    """Attach only candidate evidence to uniquely matching scoped interfaces."""
    targets = defaultdict(list)
    for response in responses or ():
        if response.get("command") not in {"show-gateways-and-servers", "show-simple-clusters", "show-interoperable-devices"}:
            continue
        for obj in response.get("data", {}).get("objects", ()):
            domain = obj.get("domain")
            domain = _uid(domain.get("uid")) if isinstance(domain, dict) else None
            uid = _uid(obj.get("uid"))
            if not domain or not uid:
                continue
            for interface in obj.get("interfaces") or ():
                if isinstance(interface, dict) and (name := _name(interface.get("name"))):
                    targets[(domain, uid, name)].append(interface)
    candidates = defaultdict(list)
    counts = Counter()
    for rows in members:
        if rows is None:
            counts["incomplete_native_members"] += 1
            continue
        for key, row in rows.items():
            if key in targets:
                candidates[key].append(row)
            else:
                counts["unmatched_candidate_interfaces"] += 1
    for key, rows in candidates.items():
        if len(targets[key]) != 1 or any(row is None for row in rows):
            counts["ambiguous_interface_identity"] += 1
            continue
        target = targets[key][0]
        # Reject a different explicit address; a missing or unspecified native
        # address is not proof of conflict or proof of identity.
        for field, native in (("ipv4-address", "ipv4"), ("ipv6-address", "ipv6")):
            address = _address(target.get(field))
            native_addresses = {row[native] for row in rows if row[native]
                                and not ipaddress.ip_address(row[native]).is_unspecified}
            if len(native_addresses) > 1 or (address and not ipaddress.ip_address(address).is_unspecified
                                            and native_addresses and address not in native_addresses):
                break
        else:
            values = defaultdict(set)
            for row in rows:
                for field, value in row["attributes"].items():
                    values[field].add(value)
            agreed = {field: next(iter(items)) for field, items in values.items() if len(items) == 1}
            conflicts = sorted(field for field, items in values.items() if len(items) != 1)
            primary = target.get("backup-interface-settings") or {}
            if target.get("backup-mtu") is not None:
                primary = {**primary, "mtu": target["backup-mtu"]}
            # Keep management settings authoritative; report native conflicts
            # separately and never replace even an empty primary attribute.
            primary_conflicts = sorted(field for field, value in agreed.items()
                                       if field in primary and primary[field] != value)
            target["backup-native-interface-evidence"] = {
                "semantics": "scoped-native-candidate-revision-unverified",
                "attributes": {field: value for field, value in agreed.items() if field not in primary_conflicts},
                "conflicting-native-fields": conflicts,
                "conflicting-management-fields": primary_conflicts,
                "matching_distinct_members": len(rows),
            }
            counts["matched_interfaces"] += 1
            counts["native_attribute_conflicts"] += len(conflicts)
            counts["management_attribute_conflicts"] += len(primary_conflicts)
            continue
        counts["interface_address_conflicts"] += 1
    return dict(counts)
