"""Read bounded operational tables from captured PAN-OS CLI output."""

from __future__ import annotations

import ipaddress
import re

COMMANDS = {
    "show interface all": "Interfaces",
    "show interface management": "Management",
    "show routing route": "Routes",
    "show vpn ike-sa": "IKE SAs",
    "show vpn ipsec-sa": "IPsec SAs",
    "show vpn flow": "VPN flows",
}
MAX_ROWS = 200
MAX_SOURCES = 20
_PROMPT = re.compile(r"^\s*>\s+(.+?)\s*$")
_NAME = re.compile(r"[A-Za-z0-9_./:@+-]{1,128}\Z")
_MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z")


def _layout(command, table, columns):
    """Compile a complete header and retain the start of each fixed-width column."""
    pattern = r"^\s*" + r"\s+".join(
        f"(?P<c{i}>{label})" for i, (_, label) in enumerate(columns)
    ) + r"\s*$"
    return command, table, re.compile(pattern, re.I), [name for name, _ in columns]


_INTERFACES = "show interface all"
_ROUTES = "show routing route"
_IKE = "show vpn ike-sa"
_IPSEC = "show vpn ipsec-sa"
_FLOW = "show vpn flow"
_PEER = r"Peer-Address"
_GW = r"Gateway Name"
_TID = r"TnID"
_SPI_IN = r"SPI\(in\)"
_SPI_OUT = r"SPI\(out\)"

_LAYOUTS = [
    _layout(_INTERFACES, "Hardware", [
        ("Name", "name"), ("ID", "id"), ("Link", "speed/duplex/state"), ("MAC", "mac address"),
    ]),
    _layout(_INTERFACES, "Logical", [
        ("Name", "name"), ("ID", "id"), ("VSYS", "vsys"), ("Zone", "zone"),
        ("Forwarding", "forwarding"), ("Tag", "tag"), ("Address", "address"),
    ]),
    _layout(_ROUTES, "Route", [
        ("Destination", "destination"), ("Next hop", "nexthop"), ("Metric", "metric"),
        ("Flags", "flags"), ("Age", "age"), ("Interface", "interface"), ("Next AS", "next-AS"),
    ]),
    _layout(_IKE, "IKE SA", [
        ("Gateway ID / Client", r"GwID/client IP"), ("Peer", _PEER), ("Gateway", _GW),
        ("_role", "Role"), ("_mode", "Mode"), ("Algorithm", "Algorithm"),
        ("_established", "Established"), ("_expiration", "Expiration"),
        ("_v", "V"), ("State", "ST"), ("_xt", "Xt"), ("_phase2", "Phase2"),
    ]),
    _layout(_IKE, "IKE SA", [
        ("Gateway ID / Client", "Gateway ID"), ("Peer", _PEER), ("Gateway", _GW),
        ("_role", "Role"), ("_sn", "SN"), ("Algorithm", "Algorithm"),
        ("_established", "Established"), ("_expiration", "Expiration"),
        ("_xt", "Xt"), ("_child", "Child"), ("State", "ST"),
    ]),
    _layout(_IKE, "Child SA", [
        ("Gateway", _GW), ("Tunnel ID", _TID), ("Tunnel", "Tunnel"), ("_gw", "GwID/IP"),
        ("_role", "Role"), ("Algorithm", "Algorithm"), ("_in", _SPI_IN),
        ("_out", _SPI_OUT), ("_msg", "MsgID"), ("State", "ST"), ("_xt", "Xt"),
    ]),
    _layout(_IKE, "Child SA", [
        ("Gateway", _GW), ("Tunnel ID", _TID), ("Tunnel", "Tunnel"), ("_id", "ID"),
        ("_parent", "Parent"), ("_role", "Role"), ("_in", _SPI_IN),
        ("_out", _SPI_OUT), ("_msg", "MsgID"), ("State", "ST"),
    ]),
    _layout(_IKE, "Child SA", [
        ("Gateway", _GW), ("Tunnel ID", _TID), ("Tunnel", "Tunnel"), ("_id", "ID"),
    ]),
    _layout(_IPSEC, "IPsec SA", [
        ("Gateway ID / Client", r"GwID/client IP"), ("Tunnel ID", _TID), ("Peer", _PEER),
        ("_tunnel_gateway", r"Tunnel\(Gateway\)"), ("Algorithm", "Algorithm"),
        ("_in", _SPI_IN), ("_out", _SPI_OUT), ("_life", r"life\(Sec/KB\)"),
        ("_remain", r"remain-time\(Sec\)"),
    ]),
    _layout(_FLOW, "Flow", [
        ("ID", "id"), ("Name", "name"), ("State", "state"), ("Monitor", "monitor"),
        ("Local IP", "local-ip"), ("Peer IP", "peer-ip"), ("Interface", "tunnel-i/f"), ("Mode", "mode"),
    ]),
]

_MANAGEMENT = {
    "runtime link speed/duplex/state": "Runtime link",
    "configured link speed/duplex/state": "Configured link",
    "port type": "Port type",
    "ip address": "IP address",
    "netmask": "Netmask",
    "default gateway": "Default gateway",
    "ipv6 address": "IPv6 address",
    "ipv6 link local address": "IPv6 link local address",
    "ipv6 default gateway": "IPv6 default gateway",
}

_COLUMNS = {
    "Interfaces": ["Table", "Name", "ID", "Link", "MAC", "VSYS", "Zone", "Forwarding", "Tag", "Address"],
    "Management": ["Field", "Value"],
    "Routes": ["Virtual router", "Destination", "Next hop", "Metric", "Flags", "Age", "Interface", "Next AS"],
    "IKE SAs": ["Table", "Version", "Gateway ID / Client", "Gateway", "Peer", "Tunnel ID", "Tunnel", "Algorithm", "State"],
    "IPsec SAs": ["Gateway ID / Client", "Tunnel ID", "Peer", "Tunnel", "Gateway", "Algorithm"],
    "VPN flows": ["ID", "Name", "State", "Monitor", "Local IP", "Peer IP", "Interface", "Mode"],
}


def _address(value: str) -> bool:
    if not re.fullmatch(r"[0-9a-fA-F:.]+(?:/[0-9]{1,3})?", value):
        return False
    try:
        ipaddress.ip_interface(value)
        return True
    except ValueError:
        return False


def _endpoint(value: str) -> bool:
    if _address(value):
        return True
    host, sep, port = value.rpartition(":")
    return bool(sep and port.isascii() and port.isdecimal() and int(port) <= 65535 and _address(host.strip("[]")))


def _safe_field(key: str, value: str) -> str:
    """Only return recognized field shapes. Never return free-form CLI lines."""
    if not value or len(value) > 128:
        return ""
    if key in ("Peer", "Local IP", "Peer IP"):
        return value if _endpoint(value) else ""
    if key == "MAC":
        return value if _MAC.fullmatch(value) else ""
    if key in ("ID", "Tunnel ID", "Tag", "Metric"):
        return value if value.isdecimal() else ""
    if key == "Destination":
        try:
            ipaddress.ip_network(value, strict=False)
            return value
        except ValueError:
            return ""
    if key == "Link":
        return value if re.fullmatch(r"[A-Za-z0-9_./()\[\]-]+", value) else ""
    if key == "Algorithm":
        return value if re.fullmatch(r"[A-Za-z0-9_.-]+(?:\s*/\s*[A-Za-z0-9_.-]+){0,5}", value) else ""
    if key == "State":
        return value if re.fullmatch(r"[A-Za-z0-9_-]+(?: [A-Za-z0-9_-]+){0,2}", value) else ""
    if key == "Flags":
        return value if re.fullmatch(r"[A-Za-z~*?!+ -]{1,20}", value) else ""
    if key == "Next hop":
        return value if len(value.split()) <= 2 and all(_NAME.fullmatch(v) for v in value.split()) else ""
    if key == "Gateway ID / Client":
        return value if all(v.isdecimal() or _address(v) for v in value.split()) else ""
    if key == "Address":
        parts = re.split(r"[ ,]+", value)
        return value if all(_address(v) or v.lower() in ("n/a", "none", "-") for v in parts) else ""
    return value if _NAME.fullmatch(value) else ""


class SnapshotCollector:
    """Collect separate captures in archive order, with per-table output limits."""

    def __init__(self, observe=None):
        self.observe = observe
        self.groups = {
            kind: {"Kind": kind, "Command": command, "Columns": _COLUMNS[kind],
                   "Captures": 0, "Sources": [], "Rows": [], "Omitted": 0, "Unparsed": 0}
            for command, kind in COMMANDS.items()
        }

    def source(self, path: str) -> SnapshotReader:
        return SnapshotReader(self, path)

    def result(self) -> list[dict]:
        return [group for group in self.groups.values() if group["Captures"]]


def snapshot_report_rows(groups: list[dict]) -> list[dict]:
    """Convert bounded observations to the existing health report format."""
    rows = []
    for group in groups:
        for row in group["Rows"]:
            rows.append({
                "Metric": "Snapshot / " + group["Kind"],
                "Value": " | ".join(f"{key}: {value}" for key, value in row["Fields"].items()),
                "Status": "Observed",
                "Source": row["Source"],
                "Line": row["Line"],
                "Command": group["Command"],
                "Evidence": f"Captured CLI output, capture {row['Capture']}",
            })
        notes = []
        if not group["Rows"]:
            notes.append("No supported rows were found")
        if group["Omitted"]:
            notes.append(f"{group['Omitted']} additional parsed rows exceed the limit")
        if group["Unparsed"]:
            notes.append(f"{group['Unparsed']} lines under recognized tables could not be parsed")
        if notes:
            source = group["Sources"][0]
            rows.append({
                "Metric": "Snapshot / " + group["Kind"],
                "Value": " | ".join(notes),
                "Status": "Unknown",
                "Source": source["Source"],
                "Line": source["Line"],
                "Command": group["Command"],
                "Evidence": "Review the captured command in the source archive",
            })
    return rows


class SnapshotReader:
    def __init__(self, collector: SnapshotCollector, path: str):
        self.collector = collector
        self.path = path
        self.command = ""
        self.capture = 0
        self.layout = None
        self.router = ""
        self.version = ""

    def feed(self, line: str, line_no: int) -> None:
        prompt = _PROMPT.match(line)
        if prompt:
            self.command = " ".join(prompt[1].lower().split())
            self.layout = None
            self.router = self.version = ""
            if self.command in COMMANDS:
                group = self.collector.groups[COMMANDS[self.command]]
                group["Captures"] += 1
                self.capture = group["Captures"]
                if len(group["Sources"]) < MAX_SOURCES:
                    group["Sources"].append({"Source": self.path, "Line": line_no})
            return
        if self.command not in COMMANDS:
            return
        group = self.collector.groups[COMMANDS[self.command]]
        line = line.rstrip("\r\n")
        stripped = line.strip()
        if not stripped or re.fullmatch(r"[\s=-]+", line):
            return
        if self.command == "show interface management":
            self._management(stripped, line_no, group)
            return
        router = re.fullmatch(r"\s*VIRTUAL ROUTER:\s*([A-Za-z0-9_./:@+-]{1,128})(?:\s+\(id\s+\d+\))?\s*", line, re.I)
        if self.command == _ROUTES and router:
            self.router = router[1]
            self.layout = None
            return
        version = re.match(r"^IKEv[12]\b", stripped, re.I)
        if self.command == _IKE and version:
            self.version = version[0]
            self.layout = None
            return
        if stripped.lower().startswith(("show ", "total ", "flags:", "virtual router:")) or re.fullmatch(
            r"[A-Za-z][A-Za-z -]*:\s*\d*\s*", stripped
        ):
            self.layout = None
            return
        for command, table, pattern, names in _LAYOUTS:
            if command != self.command:
                continue
            header = pattern.fullmatch(line)
            if header:
                self.layout = table, list(zip(names, (header.start(f"c{i}") for i in range(len(names)))))
                return
        if not self.layout:
            return
        table, columns = self.layout
        raw = {
            key: line[start:columns[i + 1][1] if i + 1 < len(columns) else None].strip()
            for i, (key, start) in enumerate(columns)
        }
        fields = {key: _safe_field(key, value) for key, value in raw.items() if not key.startswith("_")}
        if "_tunnel_gateway" in raw:
            pair = re.fullmatch(r"([^()]+)\(([^()]+)\)", raw["_tunnel_gateway"])
            if pair:
                fields["Tunnel"] = _safe_field("Tunnel", pair[1])
                fields["Gateway"] = _safe_field("Gateway", pair[2])
        required = {
            "Hardware": ("Name", "ID", "Link"), "Logical": ("Name", "ID"),
            "Route": ("Destination", "Flags"), "IKE SA": ("Gateway", "Peer"),
            "Child SA": ("Gateway", "Tunnel", "Tunnel ID"),
            "IPsec SA": ("Tunnel", "Gateway", "Peer"), "Flow": ("ID", "Name", "State"),
        }[table]
        if not all(fields.get(key) for key in required):
            group["Unparsed"] += 1
            return
        if self.command in (_INTERFACES, _IKE):
            fields["Table"] = table
        if self.command == _IKE and self.version:
            fields["Version"] = self.version
        if self.command == _ROUTES and self.router:
            fields["Virtual router"] = self.router
        self._add(group, {key: value for key, value in fields.items() if value}, line_no)

    def _management(self, line: str, line_no: int, group: dict) -> None:
        label, sep, value = line.partition(":")
        field = _MANAGEMENT.get(label.strip().lower())
        value = value.strip()
        if not sep or not field or not value:
            return
        if field.endswith("link"):
            valid = bool(re.fullmatch(r"[A-Za-z0-9_./()\[\]-]{1,80}", value))
        elif field == "Port type":
            valid = bool(_NAME.fullmatch(value))
        else:
            valid = _address(value) or value.lower() in ("none", "unknown", "n/a", "-")
        if valid:
            self._add(group, {"Field": field, "Value": value}, line_no)

    def _add(self, group: dict, fields: dict, line_no: int) -> None:
        if self.collector.observe is not None:
            self.collector.observe(group["Kind"], group["Command"], {
                "Fields": fields, "Source": self.path, "Line": line_no, "Capture": self.capture,
            })
        if len(group["Rows"]) >= MAX_ROWS:
            group["Omitted"] += 1
            return
        group["Rows"].append({"Fields": fields, "Source": self.path, "Line": line_no, "Capture": self.capture})
