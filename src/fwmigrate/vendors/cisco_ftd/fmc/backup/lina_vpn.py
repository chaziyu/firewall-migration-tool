"""Selected LINA VPN clauses. Only explicit grammar is retained."""
from __future__ import annotations

from ipaddress import ip_address, IPv4Network
import re

_NAME = r"[a-zA-Z0-9_.:@/-]{1,128}"
_MAP = re.compile(rf"crypto map ({_NAME}) ([0-9]{{1,10}}) (match address|set peer|set ikev2 ipsec-proposal|set pfs|set security-association lifetime (?:seconds|kilobytes)) ({_NAME})")
_PARENT = re.compile(rf"(group-policy|tunnel-group|interface) ({_NAME})(?: (attributes|general-attributes|webvpn-attributes|ipsec-attributes))?")
_CHILD = re.compile(rf"(split-tunnel-policy|split-tunnel-network-list value|vpn-filter value|address-pools value|default-group-policy|authentication-server-group|authorization-server-group|tunnel source interface|tunnel destination|tunnel protection ipsec profile|tunnel mode ipsec) ({_NAME})")
_OPERAND = r"(?:host [0-9.]{1,15}|[0-9.]{1,15} [0-9.]{1,15}|any4?|(?:object|object-group) " + _NAME + ")"
_ACL = re.compile(rf"access-list ({_NAME}) (?:line [0-9]+ )?(extended|standard) (permit|deny) (?:ip )?({_OPERAND})(?: ({_OPERAND}))?")


class VpnClauses:
    def __init__(self):
        self.parent = None
        self.acls = set()

    def read(self, line, indented):
        if not indented:
            self.parent = None
            if line.startswith(("interface ", "tunnel-group ", "group-policy ")):
                self.parent = _PARENT.fullmatch(line)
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
            return None
        field, value = match.groups()
        scope, name, section = self.parent.groups()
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
