"""Read bounded, direct native object candidates without assigning a domain."""

from collections import Counter
import ipaddress
import re

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text

from .backup_fwset import FWSETParseError, parse_fwset
from .backup_kernels import NATIVE

_SECTIONS = frozenset({
    "network_objects", "services", "times", "communities", "identity_roles",
    "users", "ad_users", "ad_groups", "cp_administrators",
})
_EVENT = re.compile(rb'["()]')
_QUOTED = re.compile(rb'["\\]')
_KEY = re.compile(rb":([A-Za-z_][A-Za-z_0-9]{0,79})\s*$")
_UID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_SCALAR = re.compile(r"[A-Za-z0-9_.:/,+<> -]{1,128}")
_FIELDS = frozenset({
    "ipaddr", "ipaddr6", "netmask", "netmask6", "ipaddr_first", "ipaddr_last",
    "ipaddr_first6", "ipaddr_last6", "host", "fully_qualified_domain_name",
    "port", "src_port", "icmp_type", "icmp_code", "protocol", "proto_type",
    "timeout", "use_default_session_timeout", "include_in_any", "enable_aggressive_aging",
    "aggressive_aging_timeout", "add_adtr_rule", "days_specification", "day_of_week",
    "day_of_month", "month", "hour", "minutes",
})
_TIME_FIELDS = frozenset(
    field for index in (1, 2, 3)
    for field in (f"time{index}_active", f"from_hour{index}", f"from_minute{index}",
                  f"to_hour{index}", f"to_minute{index}")
)


def _mapping(value):
    if not isinstance(value, dict):
        return {}
    result = {}
    for key, item in value.items():
        key = key.lower()
        if key in result:
            return {}
        result[key] = item
    return result


def _uid(value):
    if isinstance(value, str):
        value = value.removeprefix("{").removesuffix("}")
        if _UID.fullmatch(value):
            return value.lower()
    return None


def _prefix(tail, data, pos):
    return (tail + data[:pos])[-160:] if pos < 160 else data[pos - 160:pos]


def _references(value, limit=128):
    result = []
    stack = [value]
    while stack and len(result) < limit:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(reversed(node))
        elif isinstance(node, dict):
            node = _mapping(node)
            if (node.get("_type") == "ReferenceObject" or "table" in node) and (uid := _uid(node.get("uid"))):
                result.append({"uid": uid})
            elif "_items" in node:
                stack.append(node["_items"])
            elif "specific_identity_entities" in node:
                stack.append(node["specific_identity_entities"])
    return result


def _record_name(obj, admin, uid):
    # Native direct records commonly use the leading frame label as the name.
    for value, source in ((obj.get("name"), "object-name"), (admin.get("name"), "admin-name"),
                          (obj.get("_type"), "frame-label")):
        if isinstance(value, str) and 0 < len(value) <= 256 and not re.search(r"[\x00-\x1f\x7f]", value):
            return sanitize_raw_text(value), source
    return uid, "uid"


def _candidate_configuration(kind, fields, refs):
    """Project explicit native values without assigning a management domain."""
    result = {}
    addresses = ()
    if kind in {"host", "gateway", "gateway_ckp", "simple_gateway", "gateway_cluster", "network"}:
        addresses = (("ipaddr", "subnet4" if kind == "network" else "ipv4-address", 4),
                     ("ipaddr6", "subnet6" if kind == "network" else "ipv6-address", 6))
    elif kind in {"machines_range", "address_range", "multicast_address_range"}:
        addresses = (("ipaddr_first", "ipv4-address-first", 4), ("ipaddr_last", "ipv4-address-last", 4),
                     ("ipaddr_first6", "ipv6-address-first", 6), ("ipaddr_last6", "ipv6-address-last", 6))
    for source, target, version in addresses:
        value = fields.get(source)
        try:
            if value and ipaddress.ip_address(value).version == version:
                result[target] = value
        except ValueError:
            pass
    if kind == "network":
        for address, mask, target, version in (
            ("ipaddr", "netmask", "mask-length4", 4),
            ("ipaddr6", "netmask6", "mask-length6", 6),
        ):
            try:
                network = ipaddress.ip_network(f"{fields[address]}/{fields[mask]}", strict=False)
                if network.version == version and str(network.netmask) == fields[mask]:
                    result[target] = network.prefixlen
            except (KeyError, ValueError):
                pass
    if kind in {"tcp", "udp", "tcp_subservice"}:
        result["protocol"] = "tcp" if kind == "tcp_subservice" else kind
        for source, target in (("port", "port"), ("src_port", "source-port")):
            value = fields.get(source)
            if value and re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", value):
                bounds = [int(part) for part in value.split("-")]
                if 0 <= bounds[0] <= bounds[-1] <= 65535:
                    result[target] = value
    for field in ("members", "_items", "include", "except"):
        if field in refs:
            result[field] = refs[field]
    return result


def _candidate(raw, section):
    # Import the dispatch only after the structural scanner has found an object.
    from .backup_mgmt import _OBJECT_DISPATCH

    if b":type" not in raw.lower() or b":admininfo" not in raw.lower():
        return None
    try:
        obj = _mapping(parse_fwset(raw.decode("utf-8")))
    except (FWSETParseError, UnicodeError):
        return None
    admin = _mapping(obj.get("admininfo"))
    uid = _uid(admin.get("chkpf_uid"))
    kind = obj.get("type")
    if not uid or not isinstance(kind, str) or (kind.lower(), section) not in _OBJECT_DISPATCH:
        return None
    name, name_source = _record_name(obj, admin, uid)
    fields = {key: value for key in _FIELDS | (_TIME_FIELDS if section == "times" else frozenset())
              if isinstance(value := obj.get(key), str) and _SCALAR.fullmatch(value)}
    refs = {}
    for field in ("_items", "members", "include", "except", "locations", "users", "machines",
                  "gateways", "center_gateways", "satellite_gateways", "proto_type"):
        if values := _references(obj.get(field)):
            refs[field] = values
    result = {
        "type": "backup-native-object-candidate", "name": name, "name_source": name_source, "uid": uid,
        "source_table": section, "source_class": kind.lower(), "source_fields": fields,
        "reference_candidates": refs, "reference_limit_reached": any(len(v) == 128 for v in refs.values()),
        "semantics": "native-definition-scope-unverified",
    }
    if configuration := _candidate_configuration(kind.lower(), fields, refs):
        result["candidate_configuration"] = configuration
    branches = {}
    if section == "times":
        periods = obj.get("time_period")
        if isinstance(periods, dict):
            periods = [periods]
        if isinstance(periods, list):
            stored = []
            for period in periods[:128]:
                period = _mapping(period)
                values = {key: value for key in ("start_time", "end_time", "start_date_active", "end_date_active")
                          if isinstance(value := period.get(key), str) and _SCALAR.fullmatch(value)}
                if values:
                    stored.append(values)
            if stored:
                branches["time_period"] = stored
            if len(periods) > 128:
                branches["time_period_limit_reached"] = True
    if section == "communities":
        crypto = _mapping(obj.get("cryptography"))
        values = {key: value for key in ("cryptography_type_support", "cryptography_profile")
                  if isinstance(value := crypto.get(key), str) and _SCALAR.fullmatch(value)}
        if values:
            branches["cryptography"] = values
    if branches:
        result["source_branches"] = branches
    return result


def _rule_candidate(raw):
    try:
        obj = _mapping(parse_fwset(raw.decode("utf-8")))
    except (FWSETParseError, UnicodeError):
        return None
    admin = _mapping(obj.get("admininfo"))
    uid = _uid(admin.get("chkpf_uid"))
    if not uid:
        return None
    name, name_source = _record_name(obj, admin, uid)
    fields = {key: value for key in ("disabled", "global_location")
              if isinstance(value := obj.get(key), str) and _SCALAR.fullmatch(value)}
    refs = {key: values for key in ("src", "dst", "services", "time", "action", "track", "install")
            if (values := _references(obj.get(key)))}
    return {
        "type": "backup-native-rule-candidate", "name": name, "name_source": name_source, "uid": uid,
        "source_table": "rule", "source_fields": fields, "reference_candidates": refs,
        "semantics": "native-rule-placement-and-scope-unverified",
    }


class NativeObjectScanner:
    """Stream direct root-section records. Interrupted members yield no candidates."""

    def __init__(self, budget, *, rules=False, reference_budget=100_000):
        self.budget = budget
        self.reference_budget = reference_budget
        self.rules = rules
        self.frames = []
        self._native_frames = bytearray()
        self.record_depth = None
        self.rows = []
        self.counts = Counter()
        self.depth = 0
        self.section = None
        self.record = None
        self.buffer = None
        self.quoted = False
        self.escaped = False
        self.tail = b""
        self.invalid = False

    def _append(self, data):
        if self.buffer is None:
            return
        if len(self.buffer) + len(data) > 256 * 1024:
            self.buffer = None
            self.counts["object_size_limit"] += 1
        else:
            self.buffer.extend(data)

    def _emit_record(self, raw):
        self.counts["direct_records"] += 1
        candidate = (_rule_candidate(raw) if self.rules else _candidate(raw, self.record))
        if candidate:
            references = sum(len(items) for items in candidate["reference_candidates"].values())
            if len(self.rows) >= self.budget:
                self.invalid = True
                self.counts["candidate_limit"] += 1
                return False
            if self.counts["reference_occurrences"] + references > self.reference_budget:
                self.invalid = True
                self.counts["reference_limit"] += 1
                return False
            self.rows.append(candidate)
            self.counts["candidate_records"] += 1
            self.counts["reference_occurrences"] += references
        else:
            self.counts["unmapped_or_unparsed_records"] += 1
        return True

    def consume(self, data):
        if self.invalid:
            return
        scan = getattr(NATIVE, "scan_object_boundaries", None)
        if scan is not None and len(data) <= 1024 * 1024:
            self._consume_native(data, scan)
            return
        self._consume_python(data)

    def _consume_native(self, data, scan):
        state = (
            self.depth,
            -1 if self.record_depth is None else self.record_depth,
            self.quoted,
            self.escaped,
            self.record is not None,
            self.section,
        )
        state, events, invalid = scan(data, state, self.tail, self._native_frames, 1 if self.rules else 0)
        start = 0 if self.buffer is not None else None
        for kind, offset, label in events:
            if kind == 0:
                self.record = label
                self.buffer = bytearray()
                start = offset
            else:
                if start is not None:
                    self._append(data[start:offset])
                if self.buffer is not None:
                    keep_going = self._emit_record(bytes(self.buffer))
                    self.buffer = None
                    if not keep_going:
                        self.record = self.record_depth = None
                        self.tail = (self.tail + data)[-160:]
                        return
                self.record = self.record_depth = None
                start = None
        if invalid:
            self.invalid = True
            self.buffer = None
            return
        if start is not None:
            self._append(data[start:])
        depth, record_depth, quoted, escaped, in_record, section = state
        self.depth = depth
        self.record_depth = None if record_depth < 0 else record_depth
        self.quoted = bool(quoted)
        self.escaped = bool(escaped)
        if not in_record:
            self.record = None
            self.record_depth = None
        self.section = section
        self.tail = (self.tail + data)[-160:]

    def _consume_python(self, data):
        pos = 0
        start = 0 if self.buffer is not None else None
        while pos < len(data):
            if self.quoted:
                if self.escaped:
                    self.escaped = False
                    pos += 1
                    continue
                match = _QUOTED.search(data, pos)
                if not match:
                    break
                pos = match.end()
                if match[0] == b"\\":
                    self.escaped = True
                else:
                    self.quoted = False
                continue
            match = _EVENT.search(data, pos)
            if not match:
                break
            pos = match.end()
            token = match[0]
            if token == b'"':
                self.quoted = True
            elif token == b"(":
                if self.rules:
                    prefix = _prefix(self.tail, data, match.start())
                    key = _KEY.search(prefix)
                    frame = key[1].decode("ascii").lower() if key else None
                    if frame == "rule" and self.frames and self.frames[-1] == "rnode" and self.record is None:
                        self.record = "rule"
                        self.record_depth = self.depth + 1
                        self.buffer = bytearray()
                        start = match.start()
                    self.frames.append(frame)
                elif self.depth == 1:
                    prefix = _prefix(self.tail, data, match.start())
                    key = _KEY.search(prefix)
                    self.section = key[1].decode("ascii").lower() if key else None
                elif self.depth == 2 and self.section in _SECTIONS:
                    self.record = self.section
                    self.record_depth = 3
                    self.buffer = bytearray()
                    start = match.start()
                self.depth += 1
                if self.depth > 4096:
                    self.invalid = True
                    break
            else:
                if self.depth <= 0:
                    self.invalid = True
                    break
                if self.depth == self.record_depth and self.record:
                    if start is not None:
                        self._append(data[start:pos])
                    if self.buffer is not None:
                        keep_going = self._emit_record(bytes(self.buffer))
                        self.buffer = None
                        if not keep_going:
                            self.record = self.record_depth = None
                            break
                    self.buffer = self.record = self.record_depth = None
                    start = None
                if self.rules:
                    self.frames.pop()
                elif self.depth == 2:
                    self.section = None
                self.depth -= 1
        if start is not None:
            self._append(data[start:])
        self.tail = (self.tail + data)[-160:]

    def finish(self):
        if self.depth or self.quoted or self.record or self.invalid:
            self.rows.clear()
            self.invalid = True
