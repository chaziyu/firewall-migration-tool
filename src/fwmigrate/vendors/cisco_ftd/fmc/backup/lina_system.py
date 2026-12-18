"""Allowlisted system and VPN statements from a selected archived LINA member.

This is source evidence only; it does not establish FMC firmware, management
reachability, tunnel completeness or operational status.
"""
from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network, ip_address

from ...model import CiscoFTDManagementSetting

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


def add_system_evidence(config, text, member):
    hostnames, versions = set(), set()
    vpn_records = []
    management = []
    in_webvpn = False
    dns_group = None
    truncated = False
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
        setting = (_management(line) if not indented else None) or _system_statement(line, indented, dns_group)
        if setting:
            if len(management) >= _MAX_EVIDENCE:
                truncated = True
            else:
                name, values = setting
                management.append(CiscoFTDManagementSetting(
                    name=name, setting=name, values=values,
                    source_attributes={"source_line_number": number, "backup_member": member,
                                       "backup_source_verified": False, "source_plane": "fmc-backup-lina"},
                ))
        record = _vpn(line, in_webvpn, indented)
        if record:
            if len(vpn_records) >= _MAX_EVIDENCE:
                truncated = True
            else:
                vpn_records.append({**record, "source_line_number": number, "backup_member": member,
                                    "backup_source_verified": False})
    config.management_settings.extend(management)
    config.source_metadata["lina_system_evidence"] = {
        "hostname_candidate": next(iter(hostnames)) if len(hostnames) == 1 else None,
        "hostname_conflict": len(hostnames) > 1,
        "lina_version_candidate": next(iter(versions)) if len(versions) == 1 else None,
        "lina_version_conflict": len(versions) > 1,
        "management_statement_count": len(management),
        "vpn_statement_count": len(vpn_records),
        "evidence_limit_reached": truncated,
        "configuration_state": "ARCHIVED_UNVERIFIED",
    }
    config.source_metadata["lina_vpn_evidence"] = vpn_records
    for area, present in (("management", management), ("vpn", vpn_records)):
        if present and config.source_metadata["coverage"].get(area, {}).get("status") != "PARTIAL":
            config.source_metadata["coverage"][area] = {
                "status": "PARTIAL",
                "reason": "Selected archived LINA statements only; effective configuration and live state unverified",
            }
    return len(management) + len(vpn_records)
