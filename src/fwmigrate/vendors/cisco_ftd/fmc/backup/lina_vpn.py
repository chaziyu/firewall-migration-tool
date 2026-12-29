"""Selected LINA VPN clauses. Only explicit grammar is retained."""
from __future__ import annotations

from ipaddress import ip_address, IPv4Network
import re

_NAME = r"[a-zA-Z0-9_.:@/-]{1,128}"
_MAP = re.compile(rf"crypto map ({_NAME}) ([0-9]{{1,10}}) (match address|set peer|set ikev2 ipsec-proposal|set pfs|set security-association lifetime (?:seconds|kilobytes)) ({_NAME})")
_PROPOSALS = re.compile(rf"crypto map ({_NAME}) ([0-9]{{1,10}}) set ikev2 ipsec-proposal ((?:{_NAME})(?: {_NAME}){{0,31}})")
_PARENT = re.compile(rf"(group-policy|tunnel-group|interface) ({_NAME})(?: (attributes|general-attributes|webvpn-attributes|ipsec-attributes))?")
_CHILD = re.compile(rf"(split-tunnel-policy|split-tunnel-network-list value|vpn-filter value|address-pools value|default-group-policy|authentication-server-group|authorization-server-group|tunnel source interface|tunnel destination|tunnel protection ipsec profile|tunnel mode ipsec) ({_NAME})")
_OPERAND = r"(?:host [0-9.]{1,15}|[0-9.]{1,15} [0-9.]{1,15}|any4?|(?:object|object-group) " + _NAME + ")"
_ACL = re.compile(rf"access-list ({_NAME}) (?:line [0-9]+ )?(extended|standard) (permit|deny) (?:ip )?({_OPERAND})(?: ({_OPERAND}))?")


def _group_policy_setting(line, webvpn):
    """Accept explicit non-secret attribute forms within their native scope."""
    words = line.split()
    lower = [word.casefold() for word in words]
    if not words or len(line) > 1024:
        return None
    if webvpn:
        if len(words) == 2 and lower[0] in {
            "http-comp", "activex-relay", "file-entry", "file-browsing", "url-entry", "deny-message",
        } and lower[1] in {"none", "enable", "disable"}:
            return lower[0], [lower[1]]
        if lower[:1] == ["anyconnect"]:
            tail = lower[1:]
            protocols = (
                ["ssl", "dtls", "enable"], ["ssl", "dtls", "disable"],
            )
            if tail in protocols:
                return "anyconnect", tail
            if tail == ["modules", "value", "none"]:
                return "anyconnect", tail
            if tail in (["keep-installer", "none"], ["ask", "none", "default", "anyconnect"],
                        ["ask", "none", "default", "webvpn"]):
                return "anyconnect", tail
            if (len(tail) == 3 and tail[:2] == ["ssl", "df-bit-ignore"]
                    and tail[2] in {"enable", "disable"}):
                return "anyconnect", tail
            if (len(tail) == 4 and tail[:3] in (
                    ["firewall-rule", "client-interface", "public"],
                    ["firewall-rule", "client-interface", "private"],
            ) and tail[3] == "none"):
                return "anyconnect", tail
            if (len(tail) == 5 and tail[:2] == ["profiles", "value"] and tail[3:] == ["type", "user"]
                    and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", words[3])
                    and not re.search(r"password|secret|token|private|psk", words[3], re.I)):
                return "anyconnect", ["profiles", "value", words[3], "type", "user"]
            if (len(tail) == 2 and tail[0] == "mtu" or
                    len(tail) == 3 and tail[:2] in (["ssl", "keepalive"], ["dpd-interval", "client"],
                                                    ["dpd-interval", "gateway"])):
                if re.fullmatch(r"[0-9]{1,10}", tail[-1]):
                    return "anyconnect", tail
            if (len(tail) == 4 and tail[:3] in (["ssl", "rekey", "time"], ["ssl", "rekey", "method"])
                    and (tail[-1] == "none" or re.fullmatch(r"[0-9]{1,10}", tail[-1]))):
                return "anyconnect", tail
            if (len(tail) == 3 and tail[0] in {"ssl", "dtls"} and tail[1] == "compression"
                    and tail[2] in {"none", "deflate", "enable", "disable"}):
                return "anyconnect", tail
        return None
    key, args = lower[0], lower[1:]
    if key in {"split-tunnel-policy", "ipv6-split-tunnel-policy"} and len(args) == 1:
        if args[0] in {"tunnelall", "tunnelspecified", "excludespecified"}:
            return key, args
    if key == "vpn-tunnel-protocol" and 1 <= len(args) <= 8 and all(
        value in {"ikev1", "ikev2", "l2tp-ipsec", "ssl-client", "ssl-clientless"} for value in args
    ):
        return key, args
    if key in {"vpn-idle-timeout", "vpn-session-timeout", "user-authentication-idle-timeout",
               "vpn-simultaneous-logins"}:
        if args == ["none"] or len(args) == 1 and re.fullmatch(r"[0-9]{1,10}", args[0]):
            return key, args
        if len(args) == 2 and args[0] == "alert-interval" and re.fullmatch(r"[0-9]{1,10}", args[1]):
            return key, args
    if (key == "address-pools" and 2 <= len(args) <= 32 and args[0] == "value"
            and all(re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value) for value in words[2:])):
        return key, ["value", *words[2:]]
    if key == "address-pools" and args == ["none"]:
        return key, args
    if key in {"vpn-filter", "split-tunnel-network-list", "default-domain"}:
        if args == ["none"]:
            return key, args
        if len(words) == 3 and args[0] == "value" and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", words[2]):
            return key, ["value", words[2]]
    if key in {"client-bypass-protocol", "split-tunnel-all-dns"} and args in (["enable"], ["disable"]):
        return key, args
    if key == "vlan" and len(args) == 1 and (args[0] == "none" or re.fullmatch(r"[0-9]{1,5}", args[0])):
        return key, args
    if key in {"dns-server", "wins-server"}:
        if args == ["none"]:
            return key, args
        if 2 <= len(args) <= 9 and args[0] == "value":
            try:
                for value in words[2:]:
                    ip_address(value)
            except ValueError:
                return None
            return key, ["value", *words[2:]]
    if key == "split-dns":
        if args == ["none"]:
            return key, args
        if (len(args) >= 2 and args[0] == "value" and len(" ".join(words[2:])) <= 492
                and all(re.fullmatch(r"[A-Za-z0-9.-]{1,253}", value) for value in words[2:])):
            return key, ["value", *words[2:]]
    if key == "banner" and args == ["none"]:
        return key, args
    return None


class VpnClauses:
    def __init__(self):
        self.parent = None
        self.acls = set()
        self.webvpn_indent = None

    def read(self, line, indented, *, indent=None):
        indent = (1 if indented else 0) if indent is None else indent
        if line.startswith("!"):
            self.parent = None
            self.webvpn_indent = None
            return None
        if not indented:
            self.parent = None
            self.webvpn_indent = None
            if line.startswith(("interface ", "tunnel-group ", "group-policy ")):
                self.parent = _PARENT.fullmatch(line)
            if line.startswith("crypto map ") and (match := _PROPOSALS.fullmatch(line)):
                name, sequence, values = match.groups()
                proposals = values.split()
                return {"kind": "crypto-map-clause", "map": name, "sequence": int(sequence),
                        "field": "set ikev2 ipsec-proposal", "value": proposals[0], "values": proposals}
            if line.startswith("crypto map ") and " set ikev2 ipsec-proposal " in line:
                return None
            if line.startswith("crypto map ") and (match := _MAP.fullmatch(line)):
                name, sequence, field, value = match.groups()
                if field == "match address":
                    self.acls.add(value)
                if field.startswith("set security-association lifetime") and not value.isdecimal():
                    return None
                return {"kind": "crypto-map-clause", "map": name, "sequence": int(sequence),
                        "field": field, "value": value}
            return None
        if not self.parent or not (match := _CHILD.fullmatch(line)):
            match = None
        if not self.parent:
            return None
        scope, name, section = self.parent.groups()
        if self.webvpn_indent is not None and indent <= self.webvpn_indent:
            self.webvpn_indent = None
        if scope == "group-policy" and section == "attributes":
            if line.casefold() == "webvpn":
                self.webvpn_indent = indent
                return None
            if (not match or self.webvpn_indent is not None) and (
                setting := _group_policy_setting(line, self.webvpn_indent is not None)
            ):
                field, values = setting
                return {"kind": "group-policy-setting", "name": name, "section": section,
                        "field": field, "values": values}
            if self.webvpn_indent is not None:
                return None
        if not match:
            if scope == "tunnel-group":
                words = line.split()
                name_pattern = r"[A-Za-z0-9_.-]{1,128}"
                if (section == "general-attributes" and (
                        len(words) == 2 and words[0] == "address-pool" and re.fullmatch(name_pattern, words[1])
                        or len(words) == 3 and words[0] == "authentication-server-group"
                        and re.fullmatch(name_pattern, words[1]) and words[2].casefold() in {"local", "none"})
                        or section == "webvpn-attributes" and len(words) == 3 and words[0] == "group-alias"
                        and re.fullmatch(name_pattern, words[1]) and words[2] in {"enable", "disable"}):
                    return {"kind": "tunnel-group-setting", "name": name, "section": section,
                            "field": words[0], "values": words[1:]}
            return None
        field, value = match.groups()
        if field == "split-tunnel-policy" and value not in {"tunnelall", "tunnelspecified", "excludespecified"}:
            return None
        if field.startswith("tunnel ") != (scope == "interface"):
            return None
        if field in {"split-tunnel-network-list value", "vpn-filter value"}:
            self.acls.add(value)
        return {"kind": scope + "-clause", "name": name, "section": section, "field": field, "value": value}

    def selectors(self, text):
        if not self.acls:
            return
        for number, raw in enumerate(text.splitlines(), 1):
            if not raw.startswith("access-list ") or not (match := _ACL.fullmatch(raw.strip())):
                continue
            acl, kind, action, source, destination = match.groups()
            if acl not in self.acls or (kind == "extended") != bool(destination):
                continue
            try:
                for operand in (source, destination):
                    if operand and operand.startswith("host "):
                        ip_address(operand[5:])
                    elif operand and operand[0].isdigit():
                        IPv4Network(operand.replace(" ", "/"), strict=False)
            except ValueError:
                continue
            yield number, {"kind": "vpn-acl", "name": acl, "action": action, "source": source,
                           "destination": destination}
