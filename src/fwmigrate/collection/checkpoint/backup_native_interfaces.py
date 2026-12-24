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
from .backup_kernels import NATIVE

MAX_NATIVE_INTERFACE_RECORDS = 8192
_MAX_MEMBER_RECORDS = 2048
_MAX_OBJECT_BYTES = 256 * 1024
# Scan complete byte chunks, not indentation. Quotes and backslash escapes
# are handled separately so values cannot manufacture structural boundaries.
_SECTION_KEY = b":network_objects"
_EVENT = re.compile(rb'(?<![^\s()]):network_objects(?=[ \t\r\n(])|[()"]', re.I)
_QUOTED_EVENT = re.compile(rb'["\\]')
_INTERFACES = re.compile(rb":interfaces\s*\(\s*(?![\s)])")
_LEFT_DELIMITERS = b" \t\r\n\v\f()"
_ATTRIBUTES = re.compile(rb":(?:mtu|vlan_id|macaddress|parentinterfacename|interface_type|vpn_trusted|vpntrusted|linkduplex|linkspeed)\s*\(")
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


def _interface_entries(value, depth=0):
    # Walk only anonymous list frames and explicit interface containers.
    # Do not recurse into arbitrary topology/reference objects.
    if depth > 4:
        return
    if isinstance(value, list):
        for entry in value:
            yield from _interface_entries(entry, depth + 1)
    elif isinstance(value, dict):
        value = _mapping(value)
        if any(key in value for key in ("officialname", "interface_name", "name")):
            yield value
        else:
            for key, entry in value.items():
                if key in {"_items", "interface", "interfaces"}:
                    yield from _interface_entries(entry, depth + 1)
                elif key not in {"admininfo", "_type"} and isinstance(entry, dict):
                    mapped = _mapping(entry)
                    if any(name in mapped for name in ("officialname", "interface_name", "name")):
                        yield mapped


_GATEWAY_MARKER = re.compile(
    rb':type\s*\(\s*"?(?:' +
    b"|".join(name.encode("ascii") for name in sorted(_GATEWAY_TYPES)) +
    rb')"?\s*\)'
)


def _has_marker(pattern, normalized):
    # A literal prefix lets the regex engine skip unrelated bytes. Test the
    # original ASCII left delimiter outside the regex to preserve its grammar.
    pos = 0
    while (match := pattern.search(normalized, pos)) is not None:
        start = match.start()
        if not start or normalized[start - 1] in _LEFT_DELIMITERS:
            return True
        pos = start + 1
    return False


def _candidate_rows(raw, counts, skips):
    normalized = raw.lower()
    if not _has_marker(_INTERFACES, normalized):
        return
    counts["objects_with_interface_branch"] += 1
    if not _has_marker(_GATEWAY_MARKER, normalized):
        skips["gateway-class-marker-missing"] += 1
        return
    if not _has_marker(_ATTRIBUTES, normalized):
        skips["interface-attribute-marker-missing"] += 1
        return
    counts["gateway_candidate_records"] += 1
    # The existing bounded parser verifies nesting and direct field ownership.
    try:
        obj = _mapping(parse_fwset(raw.decode("utf-8")))
    except (FWSETParseError, UnicodeError):
        skips["interface-object-parse-failed"] += 1
        return
    admin = _mapping(obj.get("admininfo"))
    uid, domain = _uid(admin.get("chkpf_uid")), _uid(admin.get("ngmdomain"))
    kind = obj.get("type")
    if not isinstance(kind, str) or kind.lower() not in _GATEWAY_TYPES:
        skips["gateway-class-rejected"] += 1
        return
    if not uid:
        skips["gateway-admin-uid-missing"] += 1
        return
    if not domain:
        skips["gateway-admin-domain-missing"] += 1
        return
    counts["scoped_gateway_definitions"] += 1
    found = False
    for interface in _interface_entries(obj.get("interfaces")):
        found = True
        counts["interface_entries"] += 1
        # Prefer officialname as before, but do not accept conflicting explicit
        # official/interface names as an unambiguous interface identity.
        official = _name(interface.get("officialname"))
        native = _name(interface.get("interface_name"))
        if official and native and official != native:
            skips["interface-name-conflict"] += 1
            continue
        name = official or native or _name(interface.get("name"))
        if not name:
            skips["interface-name-missing"] += 1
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
            counts["candidate_interfaces"] += 1
            yield (domain, uid, name), {
                "attributes": attributes,
                "ipv4": _address(interface.get("ipaddr")),
                "ipv6": _address(interface.get("ipaddr6")),
            }
        else:
            skips["interface-attributes-empty"] += 1
    if not found:
        skips["interface-entries-missing"] += 1


class NativeInterfaceScanner:
    """Stream quote-aware direct object records with bounded memory.

    A balanced record that fails FWSET parsing or exceeds its budget is
    isolated. A lost structural boundary, unclosed section, or exhausted
    candidate budget invalidates the member instead of guessing recovery.
    """

    def __init__(self, budget):
        self.budget = min(budget, _MAX_MEMBER_RECORDS)
        self.rows = {}
        self.skips = Counter()
        self.counts = Counter()
        self.depth = 0
        self.section = None
        self.pending_section = False
        self.record_depth = None
        self.buffer = None
        self.overflow = False
        self.quoted = False
        self.escaped = False
        self.carry = b""
        self.previous = b""

    def invalidate(self):
        self.rows = None
        self.buffer = self.carry = None
        self.skips["interface-structure-interrupted"] += 1

    def _append(self, data):
        if self.buffer is None or self.overflow:
            return
        if len(self.buffer) + len(data) > _MAX_OBJECT_BYTES:
            self.buffer.clear()
            self.overflow = True
            self.skips["interface-object-size-limit"] += 1
        else:
            self.buffer.extend(data)

    def _finish_record(self):
        if not self.overflow:
            self.counts["complete_object_records"] += 1
            for key, row in _candidate_rows(self.buffer, self.counts, self.skips):
                if key in self.rows:
                    self.rows[key] = None
                    self.skips["duplicate-native-interface-identity"] += 1
                elif len(self.rows) < self.budget:
                    self.rows[key] = row
                else:
                    self.rows = None
                    self.skips["interface-record-limit"] += 1
                    break
        self.buffer = None
        self.record_depth = None
        self.overflow = False

    def consume(self, lines):
        # Line-batch compatibility for tests; production passes raw chunks.
        self.consume_bytes(b"\n".join(lines) + b"\n")

    def consume_bytes(self, chunk):
        if self.rows is None or not chunk:
            return
        data = self.carry + chunk
        self.carry = b""
        # A section marker may straddle any byte boundary. Keep only a possible
        # suffix of the fixed marker, not an unbounded line or object.
        tail = data.rfind(b":", max(0, len(data) - len(_SECTION_KEY)))
        if tail >= 0 and _SECTION_KEY.startswith(data[tail:].lower()):
            self.carry = data[tail:]
            data = data[:tail]
        self._consume_data(data)

    def _consume_data(self, data):
        scan = getattr(NATIVE, "scan_interface_candidates", None) or getattr(
            NATIVE, "scan_interface_boundaries", None
        )
        if scan is None or len(data) > 1024 * 1024:
            self._consume_data_python(data)
            return
        state = (
            self.depth, -1 if self.section is None else self.section,
            self.pending_section, -1 if self.record_depth is None else self.record_depth,
            self.quoted, self.escaped,
        )
        state, events, invalid = scan(data, state, self.previous)
        start = 0 if self.buffer is not None else None
        for kind, offset in events:
            if kind == 2:
                self.counts["network_object_sections"] += 1
            elif kind == 3:
                # C++ checked the same necessary lexical predicate on a
                # complete in-chunk record within the object size limit.
                self.counts["complete_object_records"] += 1
            elif kind == 0:
                self.buffer = bytearray()
                self.overflow = False
                start = offset
            else:
                self._append(data[start:offset])
                self._finish_record()
                start = None
                if self.rows is None:
                    return
        if invalid:
            self.invalidate()
            return
        if start is not None:
            self._append(data[start:])
        depth, section, pending, record, quoted, escaped = state
        self.depth = depth
        self.section = None if section < 0 else section
        self.pending_section = bool(pending)
        self.record_depth = None if record < 0 else record
        self.quoted = bool(quoted)
        self.escaped = bool(escaped)
        if data:
            self.previous = data[-1:]

    def _consume_data_python(self, data):
        pos = 0
        start = 0 if self.buffer is not None else None
        n = len(data)
        while pos < n and self.rows is not None:
            if self.quoted:
                if self.escaped:
                    pos += 1
                    self.escaped = False
                    continue
                match = _QUOTED_EVENT.search(data, pos)
                if match is None:
                    break
                pos = match.end()
                if match[0] == b"\\":
                    if pos < n:
                        pos += 1
                    else:
                        self.escaped = True
                else:
                    self.quoted = False
                continue
            match = _EVENT.search(data, pos)
            if match is None:
                if self.pending_section and data[pos:].strip():
                    self.pending_section = False
                break
            token = match[0]
            offset = match.start()
            if self.pending_section and data[pos:offset].strip():
                self.pending_section = False
            pos = match.end()
            if token == b'"':
                self.pending_section = False
                self.quoted = True
                continue
            if token.lower() == _SECTION_KEY:
                # Only a root-level named section; never one inside an object
                # or quoted string. Verify the left delimiter across chunks.
                self.pending_section = (
                    self.depth == 1 and self.section is None
                    and (offset != 0 or not self.previous or self.previous in b" \t\r\n()")
                )
                continue
            if token == b"(":
                self.depth += 1
                if self.depth > 4096:
                    self.invalidate()
                    return
                if self.pending_section:
                    self.section = self.depth
                    self.counts["network_object_sections"] += 1
                elif self.section is not None and self.depth == self.section + 1:
                    self.record_depth = self.depth
                    self.buffer = bytearray()
                    self.overflow = False
                    start = offset
                self.pending_section = False
            else:
                self.pending_section = False
                if self.depth <= 0:
                    self.invalidate()
                    return
                if self.record_depth == self.depth:
                    self._append(data[start:pos])
                    self._finish_record()
                    start = None
                if self.section == self.depth:
                    self.section = None
                self.depth -= 1
        if self.rows is not None and start is not None:
            self._append(data[start:])
        if data:
            self.previous = data[-1:]

    def finish(self):
        if self.rows is None:
            return
        if self.carry:
            self._consume_data(self.carry)
            self.carry = b""
        if self.depth or self.section is not None or self.record_depth is not None or self.quoted:
            self.invalidate()


def reconcile_native_interfaces(responses, members):
    """Attach only candidate evidence to uniquely matching scoped interfaces."""
    targets = defaultdict(list)
    gateway_scopes = defaultdict(set)
    for response in responses or ():
        if response.get("command") not in {"show-gateways-and-servers", "show-simple-clusters", "show-interoperable-devices"}:
            continue
        for obj in response.get("data", {}).get("objects", ()):
            domain = obj.get("domain")
            domain = _uid(domain.get("uid")) if isinstance(domain, dict) else None
            uid = _uid(obj.get("uid"))
            if not domain or not uid:
                continue
            gateway_scopes[uid].add(domain)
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
                domain, uid, _ = key
                if uid not in gateway_scopes:
                    counts["candidate_gateway_uid_unmatched"] += 1
                elif domain not in gateway_scopes[uid]:
                    counts["candidate_gateway_domain_unmatched"] += 1
                else:
                    counts["candidate_interface_name_unmatched"] += 1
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
