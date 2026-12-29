"""Cisco ASA failover, timeout, connection, and DHCP relay parser handlers."""

from __future__ import annotations

import ipaddress
import re
from typing import List, Optional

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.vendors.cisco_asa.model.dhcp import CiscoDHCPRelay, CiscoDHCPRelayServer, CiscoDHCPServer
from fwmigrate.vendors.cisco_asa.model.failover import (
    CiscoFailoverGroup,
    CiscoFailoverInterfaceIP,
    CiscoFailoverMACAddress,
    CiscoFailoverSetting,
)
from fwmigrate.vendors.cisco_asa.model.management import CiscoConnectionControl


def _parse_failover_command(self, line: str, line_number: int, children: Optional[List[str]] = None) -> None:
    parts = line.split(); lower = line.lower(); cfg = self._ensure_failover_config()
    safe = sanitize_raw_text(line); cfg.raw_lines.append(safe); cfg.source_attributes.setdefault("raw_commands", []).append(safe)
    setting = CiscoFailoverSetting(name="failover", setting=parts[0], extraction_status="PARTIAL", requires_manual_review=False, raw_lines=[safe], source_attributes={"raw_command": safe})
    self.config.failover_settings.append(setting)
    if lower in {"failover", "no failover"}: cfg.enabled = lower == "failover"
    elif len(parts) >= 4 and lower.startswith("failover lan unit "): cfg.unit_role = parts[3].lower()
    elif len(parts) >= 5 and lower.startswith("failover lan interface "): cfg.lan_interface_name, cfg.lan_interface = parts[3], parts[4]
    elif len(parts) >= 4 and lower.startswith("failover state link "): cfg.state_link_name, cfg.state_link_interface = (parts[3], parts[4]) if len(parts) > 4 else (None, parts[3])
    elif len(parts) >= 3 and lower.startswith("failover link "):
        cfg.stateful_link_name, cfg.stateful_link_interface = (parts[2], parts[3]) if len(parts) > 3 else (None, parts[2])
        cfg.state_link_name, cfg.state_link_interface = cfg.stateful_link_name, cfg.stateful_link_interface
    elif lower.startswith("failover key "): cfg.key_present = True
    elif len(parts) >= 5 and lower.startswith("failover interface ip "):
        standby_pos = next((pos for pos, value in enumerate(parts) if value.lower() == "standby"), None)
        prefix = parts[5] if len(parts) > 5 and parts[5].lower() != "standby" else None
        active = parts[4]
        family = "ipv6" if ":" in active else "ipv4"
        item = CiscoFailoverInterfaceIP(name=f"failover-ip:{line_number}", logical_name=parts[3], interface=parts[3], active_ip=active, netmask_or_prefix=prefix, address_family=family, standby_ip=parts[standby_pos + 1] if standby_pos is not None and standby_pos + 1 < len(parts) else None, raw_line=safe, raw_lines=[safe], source_order=line_number)
        for value in (item.active_ip, item.standby_ip):
            try: ipaddress.ip_interface(value or "") if "/" in (value or "") else ipaddress.ip_address(value or "")
            except ValueError: item.extraction_status="PARSE_ERROR"; item.requires_manual_review=True; item.review_reasons.append("Malformed failover interface IP")
        cfg.interface_ips.append(item)
    elif len(parts) >= 5 and lower.startswith("failover mac address "):
        item = CiscoFailoverMACAddress(name=f"failover-mac:{line_number}", interface=parts[3], active_mac=parts[4], standby_mac=parts[6] if len(parts)>6 and parts[5].lower()=="standby" else None, raw_line=safe, raw_lines=[safe], source_order=line_number)
        if not all(re.fullmatch(r"[0-9a-fA-F]{4}(?:\.[0-9a-fA-F]{4}){2}", x or "") for x in (item.active_mac, item.standby_mac) if x): item.extraction_status="PARSE_ERROR"; item.requires_manual_review=True; item.review_reasons.append("Malformed failover MAC address")
        cfg.mac_addresses.append(item)
    elif lower.startswith("failover replication http"): cfg.replication_http = True
    elif len(parts) >= 3 and lower.startswith("failover polltime "): cfg.polltime = " ".join(parts[2:])
    elif len(parts) >= 3 and lower.startswith("failover holdtime "): cfg.holdtime = " ".join(parts[2:])
    elif len(parts) >= 3 and lower.startswith("failover timeout "): cfg.timeout = " ".join(parts[2:])
    elif len(parts) >= 3 and lower.startswith("failover group "):
        try: group_id = int(parts[2])
        except ValueError: group_id = None
        group = CiscoFailoverGroup(name=f"failover-group:{parts[2] if len(parts) > 2 else line_number}", group_id=group_id, raw_lines=[safe], source_order=line_number, source_attributes={"raw_command": safe})
        for child in children or []:
            child_parts = child.split()
            if child_parts and child_parts[0].lower() in {"primary", "secondary"}: group.unit_role = child_parts[0].lower()
            elif len(child_parts) > 1 and child_parts[0].lower() == "priority":
                try: group.priority = int(child_parts[1])
                except ValueError: group.review_reasons.append("Malformed failover group priority")
            elif child_parts and child_parts[0].lower() == "preempt": group.preempt = True
            elif child_parts[:2] == ["no", "preempt"]: group.preempt = False
            elif child_parts[:2] == ["replication", "http"]: group.replication_http = True
            elif child_parts[:3] == ["no", "replication", "http"]: group.replication_http = False
            elif len(child_parts) > 1 and child_parts[0].lower() == "interface-policy": group.interface_policy = " ".join(child_parts[1:])
            elif len(child_parts) > 1 and child_parts[0].lower() == "polltime": group.polltime = " ".join(child_parts[1:])
            group.raw_children.append(sanitize_raw_text(child))
            group.raw_lines.append(sanitize_raw_text(child))
        cfg.failover_groups.append(group)
    else: cfg.extraction_status="PARTIAL"; cfg.requires_manual_review=True; cfg.review_reasons.append("Unsupported failover syntax")


def _parse_global_conn(self, line: str, line_number: int) -> CiscoConnectionControl:
    safe = sanitize_raw_text(line)
    return CiscoConnectionControl(
        name=f"unverified-global-connection:{line_number}",
        setting=line.split()[0].lower() if line.split() else "connection",
        control_type="unverified_global_connection",
        raw_lines=[safe], source_order=line_number,
        source_attributes={"raw_command": safe, "unmodeled_tokens": line.split()[1:]},
        extraction_status="UNSUPPORTED", requires_manual_review=True,
        review_reasons=["Standalone conn-prefixed syntax is not modeled as a global equivalent of MPF set connection"],
    )


def _parse_timeout_command(self, line: str, line_number: int) -> CiscoConnectionControl:
    parts = line.split()
    item = CiscoConnectionControl(
        name="timeout", setting="timeout", values=parts[1:], control_type="timeout",
        raw_lines=[line], source_order=line_number, source_attributes={"raw_command": line},
        extraction_status="PARTIAL", requires_manual_review=False,
    )
    fields = {
        "embryonic": "timeout_embryonic", "half-closed": "timeout_half_closed",
        "conn": "timeout_tcp", "udp": "timeout_udp", "icmp": "timeout_icmp",
        "xlate": "timeout_xlate", "pat-xlate": "timeout_pat_xlate",
        "sunrpc": "timeout_sunrpc", "h225": "timeout_h225", "h323": "timeout_h323",
        "sip": "timeout_sip", "sip_media": "timeout_sip_media", "sip-media": "timeout_sip_media",
    }
    extra_domains = {
        "sctp", "mgcp", "mgcp-pat", "sip-invite", "sip-disconnect",
        "sip-provisional-media", "uauth", "tcp-proxy-reassembly",
        "floating-conn", "conn-holddown", "igp",
    }
    tokens = parts[1:]
    if not tokens:
        item.extraction_status = "PARSE_ERROR"
        item.requires_manual_review = True
        item.review_reasons.append("Malformed ASA timeout duration")
        self._record_diagnostic(line_number, line, "Malformed timeout duration", "timeout")
        return item

    extra_timeouts: dict[str, str] = {}
    idx = 0
    while idx < len(tokens):
        key = tokens[idx].lower()
        if key == "igp" and idx + 1 < len(tokens) and tokens[idx + 1].lower() == "stale-route":
            key = "igp stale-route"
            idx += 1
        if key not in fields and key not in extra_domains and key != "igp stale-route":
            if idx == 0:
                item.requires_manual_review = True
                item.review_reasons.append("Unsupported timeout domain")
                return item
            item.extraction_status = "PARSE_ERROR"
            item.requires_manual_review = True
            item.review_reasons.append("Malformed ASA timeout duration")
            self._record_diagnostic(line_number, line, "Malformed timeout duration", "timeout")
            return item
        if idx + 1 >= len(tokens) or not self._valid_timeout(tokens[idx + 1]):
            item.extraction_status = "PARSE_ERROR"
            item.requires_manual_review = True
            item.review_reasons.append("Malformed ASA timeout duration")
            self._record_diagnostic(line_number, line, "Malformed timeout duration", "timeout")
            return item
        value = tokens[idx + 1]
        if key in fields:
            setattr(item, fields[key], value)
        else:
            extra_timeouts[key] = value
        idx += 2
        if key == "uauth" and idx < len(tokens) and tokens[idx].lower() in {"absolute", "inactivity"}:
            extra_timeouts["uauth_mode"] = tokens[idx].lower()
            idx += 1
    if extra_timeouts:
        item.source_attributes["extra_timeouts"] = extra_timeouts
    return item


def _dhcp_server(self, interface: str, line_number: int, *, create: bool = True) -> CiscoDHCPServer | None:
    source_context = self._line_contexts.get(line_number)
    scoped = [server for server in self.config.dhcp_servers if server.source_context == source_context]
    key = interface
    item = next((server for server in scoped if server.name == f"dhcpd:{key}"), None)
    if item is None and create:
        item = CiscoDHCPServer(
            name=f"dhcpd:{key}", interface=interface, source_order=line_number,
            extraction_status="PARTIAL", requires_manual_review=False,
        )
        self.config.dhcp_servers.append(self._with_source_context(item, line_number))
    return item


def _parse_dhcprelay_command(self, line: str, line_number: int) -> None:
    parts = line.split()
    command = parts[1].lower() if len(parts) > 1 else ""
    relay = next((item for item in self.config.dhcp_relays if item.name == "dhcprelay"), None)
    if relay is None:
        relay = CiscoDHCPRelay(name="dhcprelay", extraction_status="PARTIAL", requires_manual_review=False)
        self.config.dhcp_relays.append(relay)
    relay.raw_lines.append(line)
    relay.source_attributes.setdefault("raw_commands", []).append(line)
    relay.source_order = relay.source_order or line_number
    if command == "server" and len(parts) >= 3:
        server = parts[2]
        interface = parts[3] if len(parts) > 3 else None
        entry = CiscoDHCPRelayServer(
            server=server, interface=interface, raw=sanitize_raw_text(line), source_order=line_number,
            explicit_fields={"server", "interface"} if interface else {"server"},
        )
        relay.server_entries.append(entry)
        relay.servers.append(server)
        relay.server = relay.server or server
        relay.interface = relay.interface or interface
        if not self._ip(server):
            relay.extraction_status = "PARSE_ERROR"
            relay.review_reasons.append("DHCP relay server must be an IP address")
            self._record_diagnostic(line_number, line, "Malformed DHCP relay server", "dhcprelay")
    elif command == "enable" and len(parts) >= 3:
        relay.enabled = True
        relay.enabled_interfaces.append(parts[2])
    elif command == "timeout" and len(parts) == 3 and parts[2].isdigit():
        relay.timeout = int(parts[2])
    else:
        relay.requires_manual_review = True
        relay.review_reasons.append("Unsupported DHCP relay option")
