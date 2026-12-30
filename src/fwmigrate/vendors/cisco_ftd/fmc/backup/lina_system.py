"""Allowlisted system and VPN statements from a selected archived LINA member.

This is source evidence only; it does not establish FMC firmware, management
reachability, tunnel completeness or operational status.
"""
from __future__ import annotations

import re
from collections import Counter
from ipaddress import IPv4Address, IPv4Network, ip_address

from ...model import CiscoFTDManagementSetting, CiscoFTDSourceCoverageArea
from .lina_vpn import VpnClauses
from .lina_vpn_projection import add_lina_connection_profiles
from .lina_acl import acl_ordinal
from .field_coverage import SECRET
from .provenance import lina_source_provenance

_NAME = r"[A-Za-z0-9_.:/@+-]{1,128}"
_HOSTNAME = re.compile(r"hostname ([A-Za-z0-9][A-Za-z0-9_.-]{0,127})", re.I)
_VERSION = re.compile(r"(?:ASA Version|Cisco Adaptive Security Appliance Software Version) ([0-9][0-9A-Za-z.()_-]{0,63})", re.I)
_ACCESS = re.compile(r"(ssh|http) ([0-9.]{1,15}) ([0-9.]{1,15}) (" + _NAME + r")", re.I)
_HTTP = re.compile(r"(no )?http server enable(?: ([0-9]{1,5}))?", re.I)
_CRYPTO = re.compile(r"crypto map (" + _NAME + r") interface (" + _NAME + r")", re.I)
_IKE = re.compile(r"crypto (ikev1|ikev2) enable (" + _NAME + r")", re.I)
_TUNNEL = re.compile(r"tunnel-group (" + _NAME + r") type (ipsec-l2l|remote-access)", re.I)
_WEBVPN = re.compile(r"enable (" + _NAME + r")", re.I)
_MAX_EVIDENCE = 4096
_DNS_GROUP = re.compile(r"dns server-group (" + _NAME + r")", re.I)
_SNMP_HOST = re.compile(r"snmp-server host (" + _NAME + r") (\S+)(?:\s|$)", re.I)
_AAA_HOST = re.compile(r"aaa-server (" + _NAME + r") \((" + _NAME + r")\) host (\S+)(?:\s|$)", re.I)
_NTP = re.compile(r"ntp server (\S+)(?:\s|$)", re.I)
_LOGGING_TRAP = re.compile(
    r"logging trap (0|1|2|3|4|5|6|7|emergencies|alerts|critical|errors|warnings|notifications|informational|debugging)", re.I
)
_LOGGING_HOST = re.compile(r"logging host (" + _NAME + r") (\S+)(?: ((?:tcp|udp)/[0-9]{1,5}))?", re.I)
_DURATION = re.compile(r"[0-9]{1,5}:[0-5]?[0-9]:[0-5]?[0-9]")
_TIMEOUT_KEYS = frozenset(
    "conn half-closed udp icmp xlate pat-xlate conn-holddown floating-conn "
    "tcp-proxy-reassembly sunrpc h323 h225 mgcp mgcp-pat sip sip_media sip-invite sip-provisional-media "
    "sip-disconnect uauth tcp gre sctp esp dns".split()
)
_LEVEL = re.compile(r"[0-7]|emergencies|alerts|critical|errors|warnings|notifications|informational|debugging", re.I)


def _timeout_statement(line):
    """Read explicit duration pairs in order, stopping at unrecognized syntax."""
    words = line.split()[1:]
    values, index = [], 0
    reason = None
    while index < len(words):
        key = words[index].lower()
        if key == "igp" and index + 1 < len(words) and words[index + 1].lower() == "stale-route":
            key, width = "igp stale-route", 2
        elif key in _TIMEOUT_KEYS:
            width = 1
        else:
            reason = "unknown_setting"
            # Skip an opaque pair only when the next token is a duration.
            # Later explicit settings can still be read without interpreting it.
            if (re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", key) and index + 1 < len(words)
                    and (_DURATION.fullmatch(words[index + 1]) or words[index + 1] == "0")):
                index += 2
                continue
            break
        index += width
        if index >= len(words) or not (_DURATION.fullmatch(words[index]) or words[index] == "0"):
            reason = "invalid_duration"
            break
        values.extend((key, words[index]))
        index += 1
        if key == "uauth" and index < len(words) and words[index].lower() in {"absolute", "inactivity"}:
            values.append(words[index].lower())
            index += 1
    return ("timeout", values, "partial" if values and reason else "unsupported" if reason or not values
            else "recognized", reason or ("empty" if not values else None))


def _logging_statement(line):
    existing = _system_statement(line, False, None)
    if existing and existing[0].startswith("logging"):
        return *existing, "recognized", None
    words = line.split()
    negative = bool(words and words[0].lower() == "no")
    words = words[2:] if negative else words[1:]
    if not words:
        return "logging", [], "unsupported", "empty"
    key, args = words[0].lower(), words[1:]
    if key in {"timestamp", "emblem", "permit-hostdown", "standby"} and not args:
        return "logging " + key, ["false" if negative else "true"], "recognized", None
    if key == "message" and len(args) == 1 and re.fullmatch(r"[0-9]{1,10}", args[0]):
        return "logging message", [args[0], "disabled" if negative else "enabled"], "recognized", None
    if not negative and key == "fmc" and len(args) == 1:
        if _LEVEL.fullmatch(args[0]):
            return "logging FMC", ["level", args[0].lower()], "recognized", None
        if re.fullmatch(_NAME, args[0]) and not SECRET.search(args[0]):
            return "logging FMC", ["list", args[0]], "recognized", None
    if not negative and key == "device-id" and args and args[0].lower() in {"hostname", "context-name", "ipaddress", "string"}:
        return "logging device-id", [args[0].lower()], "partial" if len(args) > 1 else "recognized", (
            "identity_omitted" if len(args) > 1 else None)
    if key == "debug-trace" and (not args or [v.lower() for v in args] == ["persistent"]):
        return "logging debug-trace", ["false" if negative else "true", *(["persistent"] if args else [])], "recognized", None
    if not negative and key == "list" and len(args) in {3, 5}:
        name, selector, value = args[:3]
        if (re.fullmatch(_NAME, name) and not SECRET.search(name) and selector.lower() == "level"
                and _LEVEL.fullmatch(value) and
                (len(args) == 3 or args[3].lower() == "class" and re.fullmatch(_NAME, args[4])
                 and not SECRET.search(args[4]))):
            return "logging list", [name, selector.lower(), value.lower(), *args[3:]], "recognized", None
    if not negative and key in {"buffered", "console", "monitor", "asdm", "trap"} and len(args) == 1 and _LEVEL.fullmatch(args[0]):
        return "logging " + key, [args[0].lower()], "recognized", None
    return "logging", [], "unsupported", "unrecognized_syntax"


def _snmp_identity_statement(line):
    """Consume credential operands without retaining their contents."""
    words = line.split()
    if len(words) < 4 or words[:2] not in (["snmp-server", "group"], ["snmp-server", "user"]):
        return None
    kind = words[1]
    if kind == "group":
        if (len(words) == 5 and re.fullmatch(_NAME, words[2]) and words[3] == "v3"
                and words[4] in {"auth", "noauth", "priv"}):
            return "snmp group", [words[2], "v3", words[4]], "recognized", None
    elif len(words) >= 5 and all(re.fullmatch(_NAME, w) for w in words[2:4]) and words[4] == "v3":
        values = [words[2], words[3], "v3"]
        index = 5
        if index + 1 < len(words) and words[index].lower() == "engineid":
            values.append("engine-id-configured")
            index += 2
        if index < len(words) and words[index] == "encrypted":
            values.append("encrypted")
            index += 1
        if (index + 2 < len(words) and words[index] == "auth"
                and words[index + 1] in {"md5", "sha", "sha224", "sha256", "sha384"}):
            values.append("auth:" + words[index + 1])
            index += 3  # Skip the authentication password or digest.
            if index + 2 < len(words) and words[index:index + 2] == ["priv", "3des"]:
                values.append("privacy:3des")
                index += 3
            elif (index + 3 < len(words) and words[index:index + 2] == ["priv", "aes"]
                  and words[index + 2] in {"128", "192", "256"}):
                values.append("privacy:aes-" + words[index + 2])
                index += 4  # Skip the privacy password or digest.
        if index == len(words):
            return "snmp user", values, "recognized", None
    return "snmp " + kind, [], "unsupported", "unrecognized_syntax"


def system_statement_evidence(line, indented):
    """Classify selected settings without retaining unsupported command text."""
    if not indented and line.startswith(("snmp-server group ", "snmp-server user ")):
        if len(line) > 4096:
            return "snmp identity", [], "excluded", "oversized"
        return _snmp_identity_statement(line)
    lower = line.lower()
    family = next((name for name in ("logging", "timeout", "arp", "threat-detection")
                   if lower == name or lower.startswith(name + " ") or lower.startswith("no " + name + " ")), None)
    if family is None:
        return None
    if indented:
        return family, [], "excluded", "scoped_statement"
    if SECRET.search(line) or len(line) > 1024:
        return family, [], "excluded", "sensitive_or_oversized"
    if family == "logging":
        return _logging_statement(line)
    if family == "timeout" and lower.startswith("timeout "):
        return _timeout_statement(line)
    if family == "threat-detection":
        match = re.fullmatch(r"(no )?threat-detection (basic-threat|statistics)"
                             r"(?: (access-list|host|port|protocol|tcp-intercept))?", line, re.I)
        if match and (match[2].lower() == "statistics" or not match[3]):
            return "threat-detection " + match[2].lower(), [
                "negated" if match[1] else "configured", *([match[3].lower()] if match[3] else [])
            ], "recognized", None
        return family, [], "unsupported", "unrecognized_syntax"
    match = re.fullmatch(r"arp (timeout|rate-limit) ([0-9]{1,10})", line, re.I)
    if match:
        return "arp " + match[1].lower(), [match[2]], "recognized", None
    if re.fullmatch(r"(?:no )?arp permit-nonconnected", line, re.I):
        return "arp permit-nonconnected", ["false" if lower.startswith("no ") else "true"], "recognized", None
    if family == "arp" and (setting := _management(line)):
        return *setting, "recognized", None
    return family, [], "unsupported", "unrecognized_syntax"


def _address(value):
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _system_statement(line, indented, dns_group):
    """Return non-secret fields from recognized archived commands."""
    if indented and dns_group and line.lower().startswith("name-server "):
        addresses = [_address(token) for token in line.split()[1:]]
        if addresses and all(addresses):
            return "dns servers", [dns_group, *addresses]
    if indented:
        return None
    if re.fullmatch(r"(?:no )?logging enable", line, re.I):
        return "logging enabled", ["false" if line.lower().startswith("no ") else "true"]
    match = _LOGGING_TRAP.fullmatch(line)
    if match:
        return "logging trap", [match[1].lower()]
    match = _LOGGING_HOST.fullmatch(line)
    if match and (address := _address(match[2])):
        transport = match[3]
        if not transport or 1 <= int(transport.split("/")[1]) <= 65535:
            return "logging host", [match[1], address, *([transport.lower()] if transport else [])]
    if re.fullmatch(r"(?:no )?failover", line, re.I):
        return "failover enabled", ["false" if line.lower().startswith("no ") else "true"]
    if line.lower().startswith("dns name-server "):
        addresses = [_address(token) for token in line.split()[2:]]
        if addresses and all(addresses):
            return "dns servers", addresses
    match = _SNMP_HOST.match(line)
    if match and (address := _address(match[2])):
        return "snmp host", [match[1], address]
    match = _AAA_HOST.match(line)
    if match and (address := _address(match[3])):
        return "aaa server", [match[1], match[2], address]
    match = _NTP.match(line)
    if match and (address := _address(match[1])):
        return "ntp server", [address]
    if re.fullmatch(r"failover lan unit (primary|secondary)", line, re.I):
        return "failover unit", [line.split()[-1].lower()]
    return None


def _management(line):
    if not line.lower().startswith(("icmp ", "ssh ", "http ", "no http ", "dhcpd ", "dhcprelay ", "arp ", "sysopt ", "mtu ")):
        return None
    match = re.fullmatch(r"icmp (permit|deny) (any|host [0-9.]+|[0-9.]+ [0-9.]+) "
                         r"(?:(echo|echo-reply|unreachable|time-exceeded|[0-9]{1,3}) )?(" + _NAME + ")", line, re.I)
    if match:
        action, source, kind, interface = match.groups()
        try:
            if source.lower().startswith("host "):
                IPv4Address(source.split()[1])
            elif source.lower() != "any":
                IPv4Network(source.replace(" ", "/"), strict=False)
        except ValueError:
            return None
        return "icmp access", [action.lower(), source, *([kind] if kind else []), interface]
    match = re.fullmatch(r"dhcpd address ([0-9.]+)-([0-9.]+) (" + _NAME + ")", line, re.I)
    if match and _address(match[1]) and _address(match[2]) and IPv4Address(match[1]) <= IPv4Address(match[2]):
        return "dhcp pool", list(match.groups())
    match = re.fullmatch(r"(dhcpd|dhcprelay) enable (" + _NAME + ")", line, re.I)
    if match:
        return match[1].lower() + " enable", [match[2]]
    match = re.fullmatch(r"dhcprelay server ([0-9.]+) (" + _NAME + ")", line, re.I)
    if match and _address(match[1]):
        return "dhcp relay server", list(match.groups())
    match = re.fullmatch(r"dhcpd (dns|option 3 ip) ([0-9.]+(?: [0-9.]+)?)(?: interface (" + _NAME + "))?", line, re.I)
    if match and all(_address(v) for v in match[2].split()):
        return "dhcp " + match[1].lower(), [*match[2].split(), *([match[3]] if match[3] else [])]
    match = re.fullmatch(r"arp (" + _NAME + r") ([0-9.]+) ((?:[A-Fa-f0-9]{4}\.){2}[A-Fa-f0-9]{4})( alias)?", line)
    if match and _address(match[2]):
        return "static arp", [v.strip() for v in match.groups() if v]
    match = re.fullmatch(r"(sysopt noproxyarp|mtu) (" + _NAME + r")(?: ([0-9]{1,5}))?", line)
    if match and (match[1] == "mtu") == bool(match[3]):
        return match[1], [v for v in match.groups()[1:] if v]
    match = _ACCESS.fullmatch(line)
    if match:
        protocol, address, mask, interface = match.groups()
        try:
            IPv4Address(address)
            IPv4Network("0.0.0.0/" + mask)
        except ValueError:
            return None
        return protocol.lower() + " access", [address, mask, interface]
    match = _HTTP.fullmatch(line)
    if match:
        negated, port = match.groups()
        if port and not 1 <= int(port) <= 65535:
            return None
        return "http server", ["disabled" if negated else "enabled", *([port] if port else [])]
    return None


def _vpn(line, in_webvpn, indented):
    if indented:
        match = _WEBVPN.fullmatch(line) if in_webvpn else None
        return {"kind": "webvpn-interface", "interface": match[1]} if match else None
    match = _CRYPTO.fullmatch(line)
    if match:
        return {"kind": "crypto-map-binding", "map": match[1], "interface": match[2]}
    match = _IKE.fullmatch(line)
    if match:
        return {"kind": "ike-interface", "protocol": match[1].lower(), "interface": match[2]}
    match = _TUNNEL.fullmatch(line)
    if match:
        return {"kind": "tunnel-group-type", "name": match[1], "type": match[2].lower()}
    return None


def _inspection_parameter(line, protocol):
    words = line.lower().split()
    if protocol == "dns":
        if words == ["no", "tcp-inspection"] or words == ["tcp-inspection"]:
            return {"parameter": "tcp-inspection", "value": words[0] != "no"}
        if words[:2] == ["message-length", "maximum"] and len(words) in (3, 4):
            scope = words[2] if len(words) == 4 else None
            value = words[-1]
            if (scope in (None, "client", "server") and
                    (value == "auto" and scope is not None or
                     re.fullmatch(r"[0-9]{1,5}", value) and 512 <= int(value) <= 65535)):
                return {"parameter": "message-length maximum", "scope": scope,
                        "value": "auto" if value == "auto" else int(value)}
        if words in (["dns-guard"], ["no", "dns-guard"], ["protocol-enforcement"], ["no", "protocol-enforcement"]):
            return {"parameter": words[-1], "value": words[0] != "no"}
    if (protocol == "ip-options" and len(words) == 3 and words[0] in {"eool", "nop", "router-alert"}
            and words[1] == "action" and words[2] in {"allow", "drop", "clear"}):
        return {"parameter": words[0] + " action", "value": words[2]}
    return None


def _tcp_map_clause(line):
    words = line.lower().split()
    if len(words) == 2 and words[0] == "urgent-flag" and words[1] in {"allow", "clear"}:
        return {"parameter": "urgent-flag", "value": words[1]}
    if (len(words) == 5 and words[:2] == ["tcp-options", "range"]
            and all(re.fullmatch(r"[0-9]{1,3}", value) for value in words[2:4])
            and 0 <= int(words[2]) <= int(words[3]) <= 255 and words[4] in {"allow", "clear"}):
        return {"parameter": "tcp-options range", "value": words[4],
                "lower": int(words[2]), "upper": int(words[3])}
    return None


# Match complete statements only. The parent and address family are evidence,
# never an assertion that a peer is reachable or a route has been installed.
_ROUTER = re.compile(r"router (bgp|ospf|eigrp) ([0-9]{1,10})(?: vrf (" + _NAME + "))?")
_FAMILY = re.compile(r"address-family (ipv4|ipv6)(?: (unicast|multicast))?(?: vrf (" + _NAME + "))?")
_IP = r"[0-9A-Fa-f:.]{2,45}"
_ROUTING = re.compile(
    rf"neighbor {_IP} (?:remote-as [0-9]{{1,10}}|activate|route-map {_NAME} (?:in|out))"
    rf"|network {_IP}(?:/[0-9]{{1,3}}|(?: mask)? {_IP})?(?: area [0-9.]{{1,15}}| route-map {_NAME})?"
    rf"|redistribute (?:connected|static|bgp|ospf|eigrp)(?: [0-9]{{1,10}})?(?: subnets)?(?: route-map {_NAME})?"
    rf"|(?:bgp )?router-id {_IP}|area [0-9.]{{1,15}} authentication(?: message-digest)?"
    rf"|passive-interface {_NAME}"
)
_BGP_ROUTING = re.compile(
    rf"bgp log-neighbor-changes|distance bgp [0-9]{{1,3}} [0-9]{{1,3}} [0-9]{{1,3}}"
    rf"|bgp router-id vrf auto-assign"
    rf"|distribute-list {_NAME} out (?:bgp [0-9]{{1,10}}|connected|static)"
    rf"|neighbor {_IP} (?:weight [0-9]{{1,5}}|transport path-mtu-discovery(?: disable)?"
    rf"|transport connection-mode (?:active|passive))"
    r"|no (?:auto-summary|synchronization)", re.I
)
_OSPF_ROUTING = re.compile(
    r"(?:no )?log-adj-changes(?: detail)?|no capability (?:opaque|lls)|no compatible rfc1583"
    r"|ignore lsa mospf|(?:no )?nsf cisco (?:helper|enforce global)|(?:no )?nsf ietf helper", re.I
)
_ROUTE_GLOBAL = re.compile(
    rf"route-map {_NAME} (?:permit|deny) [0-9]{{1,5}}"
    rf"|(?:ipv6 )?prefix-list {_NAME}(?: seq [0-9]{{1,10}})? (?:permit|deny) {_IP}/[0-9]{{1,3}}"
    r"(?: ge [0-9]{1,3})?(?: le [0-9]{1,3})?"
    r"|track [0-9]{1,5} rtr [0-9]{1,5} reachability|sla monitor [0-9]{1,5}"
    r"|(?:no )?multicast-routing"
)
_ROUTING_AUTH = re.compile(
    r"^(?:no )?(?:authentication(?:-key)?|key-string|message-digest-key)(?:\s|$)", re.I
)


def _routing_secret(line):
    return bool(SECRET.search(line) or _ROUTING_AUTH.match(line))


class _RoutingStatements:
    def __init__(self):
        self.parent = None
        self.family = None

    def observe(self, line, indented):
        if not line:
            return None
        if not indented:
            self.parent = None
            self.family = None
        # Never retain a secret-bearing statement or use one as a parent.
        if len(line) > 1024 or _routing_secret(line):
            return None
        if not indented:
            if _ROUTER.fullmatch(line):
                self.parent = line
                return "routing process", line.split()[1:]
            if _ROUTE_GLOBAL.fullmatch(line):
                self.parent = line
                return "routing statement", line.split()
            if line.startswith("interface ") and re.fullmatch("interface " + _NAME, line):
                self.parent = line
            return None
        if not self.parent:
            return None
        if self.parent.startswith("router "):
            if line.startswith("address-family "):
                self.family = line if _FAMILY.fullmatch(line) else None
                if self.family:
                    return "routing family", [self.parent, line]
            if line == "exit-address-family":
                self.family = None
            protocol = self.parent.split()[1]
            if (_ROUTING.fullmatch(line)
                    or protocol == "bgp" and _BGP_ROUTING.fullmatch(line)
                    or protocol == "ospf" and _OSPF_ROUTING.fullmatch(line)):
                return "routing configuration", [self.parent, *([self.family] if self.family else []), line]
        elif self.parent.startswith("interface "):
            if re.fullmatch(r"(?:policy-route route-map |vrf forwarding )" + _NAME, line):
                return "interface routing", [self.parent, line]
            if re.fullmatch(r"ospf authentication(?: message-digest)?", line):
                return "ospf authentication", [self.parent, line]
        elif self.parent.startswith("route-map "):
            if re.fullmatch(r"match ip address (?:prefix-list )?" + _NAME + "|set ip next-hop " + _IP, line):
                return "route map clause", [self.parent, line]
        elif self.parent.startswith("sla monitor "):
            if re.fullmatch(r"type echo protocol ipIcmpEcho " + _IP + " interface " + _NAME, line):
                return "sla target", [self.parent, line]
        return None


_INSPECT_PROTOCOLS = frozenset(
    "dcerpc dns ftp gtp h323 http icmp icmp6 ip-options netbios pptp radius-accounting "
    "rtsp sip skinny smtp sqlnet sunrpc tftp xnet esmtp ils rsh xdmcp".split()
)


class _PolicyStatements:
    """Track explicit indentation and ownership in one selected CLI member."""

    def __init__(self, acl_identities):
        self.frames = []
        self.identities = acl_identities
        self.counts = Counter()

    def observe(self, raw, number):
        line = raw.strip()
        if not line:
            return None
        indent = len(raw.expandtabs(8)) - len(raw.expandtabs(8).lstrip())
        while self.frames and indent <= self.frames[-1]["indent"]:
            self.frames.pop()
        parent = self.frames[-1] if self.frames else None
        record = None
        if len(line) > 1024 or SECRET.search(line):
            if parent:
                self.counts["excluded"] += 1
            return None
        if not indent:
            tcp = re.fullmatch(r"tcp-map (" + _NAME + r")", line, re.I)
            match = re.fullmatch(r"policy-map(?: type inspect (" + _NAME + r"))? (" + _NAME + r")", line, re.I)
            if tcp:
                record = {"kind": "tcp-map", "name": tcp[1]}
            elif match and (not match[1] or match[1].lower() in _INSPECT_PROTOCOLS):
                record = {"kind": "policy-map", "name": match[2], "protocol": match[1].lower() if match[1] else None}
            else:
                match = re.fullmatch(r"class-map(?: type inspect (" + _NAME + r"))?"
                                     r"(?: (match-all|match-any))? (" + _NAME + r")", line, re.I)
                if match and (not match[1] or match[1].lower() in _INSPECT_PROTOCOLS):
                    record = {"kind": "class-map", "name": match[3], "protocol": match[1].lower() if match[1] else None,
                              "match_mode": match[2]}
                else:
                    match = re.fullmatch(r"service-policy (" + _NAME + r") (global|interface (" + _NAME + r"))", line, re.I)
                    if match:
                        record = {"kind": "service-policy", "target_name": match[1],
                                  "scope": "interface" if match[3] else "global", "interface": match[3]}
        elif parent:
            if parent["kind"] == "policy-map" and not parent.get("protocol"):
                match = re.fullmatch(r"class (" + _NAME + r")", line, re.I)
                if match:
                    record = {"kind": "policy-class", "target_name": match[1]}
            if parent["kind"] == "class-map":
                if re.fullmatch(r"match default-inspection-traffic", line, re.I):
                    record = {"kind": "class-match", "match": "default-inspection-traffic"}
                else:
                    match = re.fullmatch(r"match access-list (\S{1,256})", line, re.I)
                    if match and (ordinal := acl_ordinal(self.identities, match[1])) is not None:
                        record = {"kind": "class-match", "match": "access-list", "acl_ordinal": ordinal}
            if parent["kind"] == "policy-class":
                words = line.split()
                if len(words) >= 2 and words[0].lower() == "inspect" and words[1].lower() in _INSPECT_PROTOCOLS:
                    protocol = words[1].lower()
                    if len(words) == 2:
                        record = {"kind": "inspect", "protocol": protocol}
                    elif len(words) == 3 and protocol == "h323" and words[2].lower() in {"h225", "ras"}:
                        record = {"kind": "inspect", "protocol": protocol, "variant": words[2].lower()}
                    elif len(words) == 3 and protocol == "icmp" and words[2].lower() == "error":
                        record = {"kind": "inspect", "protocol": protocol, "variant": "error"}
                    elif len(words) == 3 and protocol in {"dns", "ip-options"} and re.fullmatch(_NAME, words[2]):
                        record = {"kind": "inspect", "protocol": protocol, "target_name": words[2]}
                match = re.fullmatch(r"set connection advanced-options (" + _NAME + r")", line, re.I)
                if match:
                    record = {"kind": "connection-options", "target_name": match[1]}
            if parent["kind"] == "policy-map" and parent.get("protocol") and line.lower() == "parameters":
                record = {"kind": "parameters", "protocol": parent["protocol"]}
            if parent["kind"] == "parameters":
                if parameter := _inspection_parameter(line, parent.get("protocol")):
                    record = {"kind": "inspect-parameter", "protocol": parent.get("protocol"), **parameter}
            if parent["kind"] == "tcp-map":
                if parameter := _tcp_map_clause(line):
                    record = {"kind": "tcp-map-parameter", **parameter}
        if record is None:
            if parent or line.lower().startswith(("policy-map ", "class-map ", "service-policy ")):
                self.counts["unsupported"] += 1
            return None
        record.update(line=number, indent=indent, parent_line=parent["line"] if parent else None)
        if parent:
            record["policy_line"] = parent.get("policy_line") or (parent["line"] if parent["kind"] == "policy-map" else None)
            record["class_line"] = parent.get("class_line") or (
                parent["line"] if parent["kind"] in {"class-map", "policy-class"} else None)
        if record["kind"] in {"policy-map", "class-map", "policy-class", "parameters", "tcp-map"}:
            self.frames.append(record)
        self.counts["recognized"] += 1
        return record


def _typed_system_values(name, values, line=""):
    """Decode only fields whose positions are established by the accepted grammar."""
    if name == "snmp group" and len(values) == 3:
        return {"group": values[0], "version": values[1], "security_level": values[2]}
    if name == "snmp user" and len(values) >= 3:
        result = {"user": values[0], "group": values[1], "version": values[2]}
        for value in values[3:]:
            if value.startswith("auth:"):
                result.update(authentication_protocol=value[5:], authentication_configured=True)
            elif value.startswith("privacy:"):
                result.update(privacy_protocol=value[8:], privacy_configured=True)
            elif value == "engine-id-configured":
                result["engine_id_configured"] = True
            elif value == "encrypted":
                result["encrypted"] = True
        return result
    if name in {"threat-detection basic-threat", "threat-detection statistics"} and values:
        return {"negated": values[0] == "negated", **({"statistic": values[1]} if len(values) > 1 else {})}
    if name == "timeout":
        result = []
        index = 0
        while index + 1 < len(values):
            key, duration = values[index:index + 2]
            if key not in _TIMEOUT_KEYS and key != "igp stale-route":
                break
            index += 2
            qualifier = None
            if key == "uauth" and index < len(values) and values[index] in {"absolute", "inactivity"}:
                qualifier = values[index]
                index += 1
            result.append({"setting": key, "duration": duration, "qualifier": qualifier})
        unknown = []
        words = line.lower().split()[1:]
        for index, key in enumerate(words[:-1]):
            if (key in _TIMEOUT_KEYS or key == "stale-route" or SECRET.search(key)
                    or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", key)):
                continue
            duration = words[index + 1]
            if _DURATION.fullmatch(duration) or duration == "0":
                unknown.append({"setting": key, "duration": duration})
        return {"timeouts": result, **({"unrecognized": unknown} if unknown else {})}
    if name == "logging host" and len(values) in {2, 3}:
        result = {"interface": values[0], "address": values[1]}
        if len(values) == 3:
            transport, port = values[2].split("/")
            result.update(transport=transport, port=int(port))
        return result
    if name == "snmp host" and len(values) == 2:
        result = {"interface": values[0], "address": values[1]}
        match = _SNMP_HOST.match(line)
        words = line[match.end():].split() if match else []
        index = 0
        if words and words[0].lower() in {"trap", "poll"}:
            result["mode"] = words[0].lower()
            index += 1
        if index < len(words) and words[index].lower() == "community":
            index += 1
            if index < len(words) and words[index] in {"0", "8"}:
                index += 1
            index += 1  # Never retain the community value.
        if index + 1 < len(words) and words[index].lower() == "version" and words[index + 1].lower() in {"1", "2c", "3"}:
            result["version"] = words[index + 1].lower()
            index += 2
            if result["version"] == "3":
                index += 1  # The following username is not projected.
        if (index + 1 < len(words) and words[index].lower() == "udp-port"
                and re.fullmatch(r"[0-9]{1,5}", words[index + 1])):
            port = int(words[index + 1])
            if 1 <= port <= 65535:
                result["udp_port"] = port
        return result
    if name in {"logging enabled", "failover enabled"} and len(values) == 1:
        return {"enabled": values[0] == "true"}
    if name == "logging message" and len(values) == 2 and values[0].isdigit():
        return {"message_id": int(values[0]), "enabled": values[1] == "enabled"}
    if name == "logging debug-trace" and values:
        if "persistent" in values[1:]:
            return {"persistent": values[0] == "true"}
        return {"enabled": values[0] == "true"}
    if name == "logging FMC" and len(values) == 2:
        return {"selector_type": values[0], "selector": values[1]}
    if name == "http server" and values:
        return {"enabled": values[0] == "enabled", **({"port": int(values[1])} if len(values) == 2 else {})}
    if name == "mtu" and len(values) == 2 and values[1].isdigit():
        return {"interface": values[0], "mtu": int(values[1])}
    if name == "dns servers" and line.lower().startswith("name-server ") and len(values) > 1:
        return {"group": values[0], "servers": list(values[1:])}
    if name in {"dns servers", "ntp server"}:
        return {"servers": list(values)}
    return {}


def add_system_evidence(config, text, member, *, acl_identities=None, acl_bindings=()):
    hostnames, versions = set(), set()
    vpn_records = []
    clauses = VpnClauses()
    management = []
    in_webvpn = False
    dns_group = None
    truncated = False
    routing = _RoutingStatements()
    routing_count = 0
    routing_accounting = Counter()
    statement_counts = Counter()
    policy = _PolicyStatements(acl_identities if acl_identities is not None else {})
    policy_rows = []
    bindings = {row["line"]: row for row in acl_bindings}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        indented = bool(raw[:1].isspace())
        if not indented:
            in_webvpn = line.casefold() == "webvpn"
            match = _DNS_GROUP.fullmatch(line)
            dns_group = match[1] if match else None
            match = _HOSTNAME.fullmatch(line)
            if match and len(hostnames) < 32:
                hostnames.add(match[1])
            match = _VERSION.fullmatch(line)
            if match and len(versions) < 32:
                versions.add(match[1])
        policy_record = policy.observe(raw, number)
        binding = bindings.get(number)
        evidence = system_statement_evidence(line, indented)
        status = reason = None
        if evidence:
            name, values, status, reason = evidence
            family = line.lower().removeprefix("no ").split()[0]
            statement_counts[family + "." + status] += 1
            if reason:
                statement_counts[family + "." + reason] += 1
        setting = routing.observe(line, indented)
        if line and indented and routing.parent and routing.parent.startswith("router "):
            if _routing_secret(line):
                routing_accounting["secret_excluded"] += 1
            elif setting:
                routing_accounting["recognized"] += 1
            elif line == "exit-address-family":
                routing_accounting["scope_control"] += 1
            else:
                routing_accounting["unrecognized"] += 1
        if setting:
            routing_count += 1
        elif policy_record:
            setting = (policy_record["kind"], [str(policy_record.get(key)) for key in
                       ("name", "target_name", "protocol", "variant", "match", "scope", "interface", "acl_ordinal")
                       if policy_record.get(key) is not None])
        elif binding:
            setting = ("access-group", [str(binding["acl_ordinal"]), binding["scope"],
                                        *([binding["interface"]] if binding["interface"] else [])])
        elif evidence:
            setting = (name, values) if status in {"recognized", "partial"} else None
        else:
            setting = (_management(line) if not indented else None) or _system_statement(line, indented, dns_group)
        if setting:
            if len(management) >= _MAX_EVIDENCE:
                truncated = True
                if evidence and status in {"recognized", "partial"}:
                    statement_counts[family + "." + status] -= 1
                    statement_counts[family + ".truncated"] += 1
            else:
                name, values = setting
                attrs = {"source_line_number": number, "backup_member": member,
                         "backup_source_verified": False, "source_plane": "fmc-backup-lina",
                         **lina_source_provenance(
                             config,
                             member=member,
                             source_path="lina/system",
                             resource_kind="management-setting",
                             line_start=number,
                         )}
                if status:
                    attrs.update(statement_status=status)
                    if reason:
                        attrs["statement_reason"] = reason
                if policy_record:
                    attrs["policy_map_evidence"] = policy_record
                    policy_rows.append(policy_record)
                if binding:
                    attrs["acl_binding"] = binding
                management.append(CiscoFTDManagementSetting(
                    name=name, setting=name, values=values, typed_values=_typed_system_values(name, values, line),
                    source_attributes=attrs,
                ))
        expanded = raw.expandtabs(8)
        indent = len(expanded) - len(expanded.lstrip())
        record = clauses.read(line, indented, indent=indent) or _vpn(line, in_webvpn, indented)
        if record:
            if len(vpn_records) >= _MAX_EVIDENCE:
                truncated = True
            else:
                vpn_records.append({**record, "source_line_number": number, "backup_member": member,
                                    "backup_source_verified": False})
    for number, record in clauses.selectors(text):
        if len(vpn_records) >= _MAX_EVIDENCE:
            truncated = True
            break
        vpn_records.append({**record, "source_line_number": number, "backup_member": member,
                            "backup_source_verified": False})
    vpn_records.sort(key=lambda row: row["source_line_number"])
    if not truncated:
        add_lina_connection_profiles(config, vpn_records, member)
    config.management_settings.extend(management)
    config.source_metadata["lina_system_evidence"] = {
        "hostname_candidate": next(iter(hostnames)) if len(hostnames) == 1 else None,
        "hostname_conflict": len(hostnames) > 1,
        "lina_version_candidate": next(iter(versions)) if len(versions) == 1 else None,
        "lina_version_conflict": len(versions) > 1,
        "management_statement_count": len(management),
        "routing_statement_count": routing_count,
        "vpn_statement_count": len(vpn_records),
        "evidence_limit_reached": truncated,
        "configuration_state": "ARCHIVED_UNVERIFIED",
    }
    config.source_metadata["lina_vpn_evidence"] = vpn_records
    config.source_metadata["lina_system_statement_counts"] = dict(statement_counts)
    config.source_metadata["lina_routing_accounting"] = dict(routing_accounting)
    config.source_metadata["lina_policy_map_rows"] = policy_rows
    if policy.counts["recognized"] > len(policy_rows):
        policy.counts["truncated"] = policy.counts["recognized"] - len(policy_rows)
        policy.counts["recognized"] = len(policy_rows)
    config.source_metadata["lina_policy_map_counts"] = dict(policy.counts)
    for area, present in (("management", len(management) > routing_count), ("routing", routing_count), ("vpn", vpn_records)):
        existing = config.source_coverage.root.get(area)
        if present and (not isinstance(existing, CiscoFTDSourceCoverageArea) or existing.status != "PARTIAL"):
            config.set_coverage_area(area, {
                "status": "PARTIAL",
                "reason": "Selected archived LINA statements only; effective configuration and live state unverified",
            })
    return len(management) + len(vpn_records)
