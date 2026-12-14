from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from fwmigrate.vendors.cisco_asa.acl_parser import parse_acl_binding, parse_acl_line, reconcile_acl_object_service_operands
from fwmigrate.vendors.cisco_asa.model.acl import CiscoACLRemark
from fwmigrate.vendors.cisco_asa.model.address import CiscoNetworkGroup, CiscoNetworkGroupMember, CiscoNetworkObject
from fwmigrate.vendors.cisco_asa.model.context import CiscoMultiContextSystem
from fwmigrate.vendors.cisco_asa.model.dhcp import CiscoDHCPServer
from fwmigrate.vendors.cisco_asa.model.diagnostics import CiscoDiagnostic
from fwmigrate.vendors.cisco_asa.model.failover import CiscoFailoverConfig
from fwmigrate.vendors.cisco_asa.model.groups import CiscoNamedGroup, CiscoNamedGroupMember
from fwmigrate.vendors.cisco_asa.model.management import CiscoConnectionControl, CiscoDNSServerGroup, CiscoDNSSettings, CiscoHTTPServerConfig, CiscoSystemSettings
from fwmigrate.vendors.cisco_asa.model.mpf import CiscoClassMap, CiscoMPFConnectionAction, CiscoMPFPoliceAction, CiscoPolicyMap, CiscoPolicyMapClass, CiscoServicePolicy, CiscoTCPMap
from fwmigrate.vendors.cisco_asa.model.schedule import CiscoTimeRange, CiscoTimeRangeClause
from fwmigrate.vendors.cisco_asa.model.service import CiscoNetworkServiceObject, CiscoServiceGroup, CiscoServiceGroupMember, CiscoServiceObject
from fwmigrate.vendors.cisco_asa.model.source import CiscoASAConfig
from fwmigrate.vendors.cisco_asa.model.zone import CiscoTrafficZone
from fwmigrate.vendors.cisco_asa.net_utils import normalize_ipv4_network
from fwmigrate.vendors.cisco_asa.service_parser import parse_service_clause
from fwmigrate.extraction.sanitize import sanitize_raw_text
from .evaluators import _mark_explicit
from .evaluators.management import ManagementEvaluator
from .evaluators.routing import RoutingEvaluator
from .evaluators.nat import NATEvaluator
from .evaluators.identity import IdentityEvaluator
from .evaluators.vpn import VPNEvaluator
from .evaluators.contexts import ContextsEvaluator
from .evaluators.interfaces import InterfaceEvaluator, _parse_interface_header


class CiscoASAParser(InterfaceEvaluator, ManagementEvaluator, RoutingEvaluator, NATEvaluator, IdentityEvaluator, VPNEvaluator, ContextsEvaluator):
    """Deterministic offline parser for Cisco ASA running configuration."""

    def __init__(self, content: str, zone_mapping: Optional[Dict[str, str]] = None):
        self.raw_lines = content.splitlines()
        self.zone_mapping = zone_mapping or {}
        self.config = CiscoASAConfig()
        self._nat_section_counts: Dict[str, int] = {}
        self._line_contexts: Dict[int, Optional[str]] = {}

    def _management_owner(self, line_number: int) -> Any:
        context = self._line_contexts.get(line_number)
        if context is None:
            return self.config
        owner = next((item for item in self.config.contexts if item.name == context), None)
        if owner is None:
            owner = self._context_definition(context, sanitize_raw_text(self.raw_lines[line_number - 1]))
        return owner

    def _ensure_dns_settings(self, line_number: int) -> CiscoDNSSettings:
        owner = self._management_owner(line_number)
        if owner.dns_settings is None:
            owner.dns_settings = self._with_source_context(CiscoDNSSettings(name="system-dns"), line_number)
        return owner.dns_settings

    def _ensure_system_settings(self, line_number: int) -> CiscoSystemSettings:
        owner = self._management_owner(line_number)
        if owner.system_settings is None:
            owner.system_settings = self._with_source_context(CiscoSystemSettings(name="system"), line_number)
        return owner.system_settings

    def _ensure_failover_config(self) -> CiscoFailoverConfig:
        if self.config.failover_config is None:
            self.config.failover_config = CiscoFailoverConfig(name="failover")
        return self.config.failover_config

    def _ensure_http_server(self, line_number: int) -> CiscoHTTPServerConfig:
        owner = self._management_owner(line_number)
        if owner.http_server is None:
            owner.http_server = CiscoHTTPServerConfig()
        return owner.http_server

    def _ensure_multi_context_system(self) -> CiscoMultiContextSystem:
        if self.config.multi_context_system is None:
            self.config.multi_context_system = CiscoMultiContextSystem()
        return self.config.multi_context_system


    def _resolve_declared_name_alias(self, token: str, line_number: int) -> str:
        from .parser_handlers.objects import _resolve_declared_name_alias
        return _resolve_declared_name_alias(self, token, line_number)

    def _parse_name_alias_line(self, line: str, line_number: int) -> bool:
        from .parser_handlers.objects import _parse_name_alias_line
        return _parse_name_alias_line(self, line, line_number)

    def _with_source_context(self, record: Any, line_number: int) -> Any:
        context = self._line_contexts.get(line_number)
        if context is not None:
            if hasattr(record, "source_context"):
                record.source_context = context
            if hasattr(record, "source_attributes"):
                record.source_attributes["source_context"] = context
        return record

    def _record_unsupported(self, line_number: int, line: str, reason: str) -> None:
        self.config.unsupported_commands.append(
            {
                "line_number": line_number,
                "raw_line": sanitize_raw_text(line),
                "reason": reason,
                "source_context": self._line_contexts.get(line_number),
            }
        )

    def _record_diagnostic(
        self, line_number: int, line: str, reason: str, section: str,
        object_name: Optional[str] = None, extraction_effect: str = "PARSE_ERROR",
    ) -> None:
        diagnostic = CiscoDiagnostic(
            line_number=line_number, section=section, object_name=object_name,
            source_context=self._line_contexts.get(line_number),
            raw_line=sanitize_raw_text(line), reason=reason, extraction_effect=extraction_effect,
            severity="error" if extraction_effect == "PARSE_ERROR" else "warning",
        )
        self.config.diagnostics.append(diagnostic)
        if extraction_effect == "PARSE_ERROR":
            self.config.parse_errors.append(diagnostic.model_dump())





    def _parse_failover_command(self, line: str, line_number: int) -> None:
        from .parser_handlers.system import _parse_failover_command
        return _parse_failover_command(self, line, line_number)

    @staticmethod
    def _append_unique(values: List[str], additions: Iterable[str]) -> None:
        for value in additions:
            if value not in values:
                values.append(value)








    @staticmethod
    def _mpf_partial(record: Any, reason: str) -> None:
        record.extraction_status = "PARTIAL"
        record.requires_manual_review = True
        if reason not in record.review_reasons:
            record.review_reasons.append(reason)

    def _mpf_parse_error(self, record: Any, line_number: int, line: str, section: str, reason: str) -> None:
        record.extraction_status = "PARSE_ERROR"
        record.requires_manual_review = True
        if hasattr(record, "review_reasons") and reason not in record.review_reasons:
            record.review_reasons.append(reason)
        self._record_diagnostic(line_number, line, reason, section, getattr(record, "name", None))





    @staticmethod
    def _valid_timeout(value: str) -> bool:
        return bool(re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", value)) and int(value.split(":", 1)[0]) >= 0 and int(value.split(":")[1]) < 60 and int(value.rsplit(":", 1)[1]) < 60

    def _parse_global_conn(self, line: str, line_number: int) -> CiscoConnectionControl:
        from .parser_handlers.system import _parse_global_conn
        return _parse_global_conn(self, line, line_number)

    def _parse_timeout_command(self, line: str, line_number: int) -> None:
        from .parser_handlers.system import _parse_timeout_command
        return _parse_timeout_command(self, line, line_number)


    @staticmethod
    def _ip(value: str) -> bool:
        try:
            return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
        except ValueError:
            return False

    def _dhcp_server(self, interface_name: str, line_number: int, *, create: bool = True) -> Optional[CiscoDHCPServer]:
        from .parser_handlers.system import _dhcp_server
        return _dhcp_server(self, interface_name, line_number, create=create)


    def _parse_dhcprelay_command(self, line: str, line_number: int) -> None:
        from .parser_handlers.system import _parse_dhcprelay_command
        return _parse_dhcprelay_command(self, line, line_number)




    def _parse_network_object(self, lines: List[str], index: int) -> CiscoNetworkObject:
        from .parser_handlers.objects import _parse_network_object
        return _parse_network_object(self, lines, index)


    def parse_raw(self) -> CiscoASAConfig:
        self.config = CiscoASAConfig()
        self._nat_section_counts = {}
        lines = [line.rstrip() for line in self.raw_lines]
        self._line_contexts = self._build_context_ownership(lines)
        remarks: Dict[str, List[str]] = {}
        pending_global_mtu: List[Dict[str, Any]] = []
        i = 0
        while i < len(lines):
            raw = lines[i]
            line = raw.strip()
            line_number = i + 1
            admin_match = re.fullmatch(r"admin-context\s+(\S+)", line, re.I)
            if admin_match:
                system = self._ensure_multi_context_system()
                system.admin_context_name = admin_match.group(1)
                system.raw_lines.append(sanitize_raw_text(line))
                i += 1
                continue
            if re.fullmatch(r"no\s+admin-context(?:\s+\S+)?", line, re.I):
                system = self._ensure_multi_context_system()
                system.admin_context_name = None
                system.raw_lines.append(sanitize_raw_text(line))
                i += 1
                continue
            serial_match = re.match(r"^:\s*Serial\s+Number:\s*(\S+)", line, re.IGNORECASE)
            if serial_match:
                if self.config.serial_number is None:
                    self.config.serial_number = serial_match.group(1)
                i += 1
                continue
            if not line or line.startswith((":", "!")):
                i += 1
                continue
            version_match = re.match(r"^ASA\s+Version\s+(\S+)", line, re.IGNORECASE)
            if version_match:
                self.config.version = version_match.group(1)
                i += 1
                continue
            if line.lower().startswith("hostname "):
                self._parse_hostname_line(line, line_number)
                i += 1
                continue
            if line.lower() == "names":
                system = self._ensure_system_settings(line_number)
                system.names_enabled = True
                _mark_explicit(system, "names_enabled")
                system.raw_lines.append(sanitize_raw_text(line))
                i += 1
                continue
            if line.lower().startswith("name "):
                self._parse_name_alias_line(line, line_number)
                i += 1
                continue

            if self._parse_additional_source_setting(line, line_number):
                i += 1
                continue

            # no is stateful Cisco syntax, not a textual inverse. Only forms
            # with an unambiguous final-state meaning are applied here.
            if line.lower().startswith("no "):
                if line.lower().startswith("no vpn-addr-assign "):
                    # Parsed in the source-only VPN pass below. Do not also
                    # classify a supported explicit negation as unsupported.
                    i += 1
                    continue
                if line.lower() == "no names":
                    system = self._ensure_system_settings(line_number)
                    system.names_enabled = False
                    _mark_explicit(system, "names_enabled")
                    system.raw_lines.append(sanitize_raw_text(line))
                    i += 1
                    continue
                if line.lower() == "no sysopt connection permit-vpn":
                    self._parse_sysopt_permit_vpn(line, line_number, False)
                    i += 1
                    continue
                if line.lower() in {"no failover", "no logging enable"}:
                    (self._parse_failover_command if line.lower() == "no failover" else self._parse_management_command)(line, line_number)
                    i += 1
                    continue
                if line.lower().startswith("no threat-detection "):
                    self.config.connection_controls.append(self._parse_threat_detection(line, line_number))
                    i += 1
                    continue
                if line.lower().startswith("no service-policy "):
                    record = self._with_source_context(self._parse_service_policy_line(line, line_number), line_number)
                    self.config.service_policies.append(record)
                    i += 1
                    continue
                if line.lower().startswith("no http server "):
                    self._parse_no_http_server(line, line_number)
                    i += 1
                    continue
                if line.lower().startswith((
                    "no ntp authenticate",
                    "no ntp trusted-key ",
                    "no ntp authentication-key ",
                )):
                    self._parse_management_command(line, line_number)
                    i += 1
                    continue
                if line.lower() == "no monitor-interface" or line.lower().startswith("no monitor-interface "):
                    parts = line.split()
                    name = parts[2] if len(parts) > 2 else ""
                    if name:
                        self._ensure_failover_config().interface_monitoring[name] = False
                    i += 1
                    continue
                negated = line[3:].strip()
                if negated.lower().startswith("access-group "):
                    binding = parse_acl_binding(negated, line_number)
                    if binding:
                        self.config.acl_bindings = [
                            item for item in self.config.acl_bindings
                            if item.raw_line.lower() != binding.raw_line.lower()
                        ]
                        self._record_unsupported(line_number, line, "Negated ACL binding is preserved as source-only state")
                        i += 1
                        continue
                self._record_unsupported(line_number, line, "Negated Cisco ASA command is preserved as source-only state")
                i += 1
                continue

            if line.lower() == "sysopt connection permit-vpn":
                self._parse_sysopt_permit_vpn(line, line_number, True)
                i += 1
                continue

            dns_group = re.match(r"^dns\s+server-group\s+(\S+)", line, re.IGNORECASE)
            if dns_group:
                i = self._parse_dns_server_group(lines, i, line_number, line, dns_group)
                continue

            # Source-oriented settings: keep exact command evidence and only
            # project values whose syntax is unambiguous.
            lower = line.lower()
            switch = re.match(r"^changeto\s+context\s+(\S+)$", line, re.IGNORECASE)
            if switch or re.match(r"^changeto\s+(?:system|admin)$", line, re.IGNORECASE):
                if switch:
                    self._context_definition(switch.group(1), line).source_attributes["execution_space_marker"] = True
                i += 1
                continue
            if lower.startswith(("clock timezone ", "ntp ", "ssh ", "http ", "telnet ",
                                 "snmp-server ", "logging ", "management-access ", "domain-name ",
                                 "same-security-traffic ", "enable ", "no logging enable")) or lower == "enable":
                self._parse_management_command(line, line_number)
                i += 1
                continue
            if re.match(r"^icmp\s+(?:permit|deny)\s+", line, re.IGNORECASE):
                self._parse_icmp_management_command(line, line_number)
                i += 1
                continue
            if re.match(r"^dns-group\s+\S+$", line, re.I):
                self._parse_dns_group_selection(line, line_number)
                i += 1
                continue
            if re.match(r"^crypto\s+ca\s+trustpoint\s+\S+", line, re.I):
                i = self._parse_trustpoint_block(lines, i)
                continue
            certificate = re.fullmatch(r"crypto\s+ca\s+certificate\s+chain\s+(\S+)", line, re.I)
            if certificate:
                i = self._parse_certificate_chain(lines, i, line, line_number, certificate)
                continue
            zone_match = re.match(r"^zone(?:\s+name)?\s+(\S+)$", line, re.IGNORECASE)
            if zone_match:
                zone = CiscoTrafficZone(
                    name=zone_match.group(1), raw_lines=[line],
                    source_attributes={"raw_command": line},
                )
                i += 1
                while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
                    child = lines[i].strip()
                    zone.raw_lines.append(child)
                    child_match = re.match(r"^(?:zone-member|interface)\s+(\S+)$", child, re.IGNORECASE)
                    if child_match:
                        if child_match.group(1) not in zone.members:
                            zone.members.append(child_match.group(1))
                    else:
                        zone.raw_extra.setdefault("unmodeled_lines", []).append(child)
                    i += 1
                self.config.traffic_zones.append(self._with_source_context(zone, line_number))
                continue
            if lower == "failover" or lower.startswith("failover "):
                children = []
                if lower.startswith("failover group "):
                    j = i + 1
                    while j < len(lines) and lines[j][:1].isspace() and not lines[j].strip().startswith("!"):
                        children.append(lines[j].strip()); j += 1
                    self._parse_failover_command(line, line_number, children)
                    i = j
                    continue
                self._parse_failover_command(line, line_number)
                i += 1
                continue
            if lower.startswith(("monitor-interface ", "no monitor-interface ")) or lower == "no monitor-interface":
                enabled = not lower.startswith("no ")
                name = line.split()[-1] if enabled else (line.split()[1] if len(line.split()) > 1 else "")
                if name:
                    failover = self._ensure_failover_config()
                    failover.interface_monitoring[name] = enabled
                    failover.raw_lines.append(sanitize_raw_text(line))
                    failover.source_attributes.setdefault("raw_commands", []).append(sanitize_raw_text(line))
                i += 1
                continue
            if lower.startswith(("dhcpd ", "dhcprelay ", "dns ", "timezone ",
                                 "context ", "admin-context ", "admin-context",
                                 "allocate-interface ", "allocate-interface", "config-url ", "config-url", "resource-class ", "resource-class", "threat-detection ", "conn ", "conn-",
                                 "embryonic-conn-", "per-client-",
                                 "timeout ")):
                attrs = {"raw_command": line}
                if lower.startswith(("conn ", "conn-", "embryonic-conn-", "per-client-")):
                    self.config.connection_controls.append(self._parse_global_conn(line, line_number))
                elif lower.startswith("timeout "):
                    self.config.connection_controls.append(self._parse_timeout_command(line, line_number))
                elif lower.startswith("threat-detection "):
                    self.config.connection_controls.append(self._parse_threat_detection(line, line_number))
                elif lower.startswith("dhcpd "):
                    self._parse_dhcpd_command(line, line_number)
                elif lower.startswith("dhcprelay "):
                    self._parse_dhcprelay_command(line, line_number)
                elif lower.startswith("dns "):
                    parts = line.split()
                    if len(parts) >= 3 and parts[1].lower() == "domain-lookup":
                        dns_settings = self._ensure_dns_settings(line_number)
                        dns_settings.lookup_interfaces.append(parts[2])
                        _mark_explicit(dns_settings, "lookup_interfaces")
                        dns_settings.raw_lines.append(line)
                        dns_settings.source_attributes.setdefault("raw_commands", []).append(line)
                        i += 1
                        continue
                    group = parts[1] if len(parts) > 1 else "default"
                    record = next((item for item in self.config.dns_server_groups if item.name == group), None)
                    if record is None:
                        record = CiscoDNSServerGroup(name=group, raw_lines=[], source_attributes={"raw_commands": []})
                        self.config.dns_server_groups.append(record)
                    record.raw_lines.append(line)
                    record.source_attributes.setdefault("raw_commands", []).append(line)
                elif lower.startswith("context ") or lower == "admin-context" or lower in {"allocate-interface", "config-url", "resource-class"} or lower.startswith(("allocate-interface ", "config-url ", "admin-context ", "resource-class ")):
                    self._parse_context_command(line, line_number)
                else:
                    self.config.connection_controls.append(CiscoConnectionControl(name=line.split()[0], setting=line.split()[0], values=line.split()[1:], raw_lines=[line], source_attributes=attrs))
                i += 1
                continue

            header = _parse_interface_header(line)
            if header:
                i = self._parse_interface_block(header, lines, i, line_number, line)
                continue

            match = re.match(r"^object\s+network\s+(\S+)", line, re.IGNORECASE)
            if match:
                obj_name = match.group(1)
                i += 1
                block: List[str] = []
                while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
                    block.append(lines[i].strip())
                    i += 1
                source_context = self._line_contexts.get(line_number)
                nat_only_block = bool(block) and all(sub.lower().startswith("nat ") for sub in block)
                existing = next(
                    (
                        item
                        for item in self.config.network_objects
                        if item.name == obj_name and item.source_context == source_context
                    ),
                    None,
                ) if nat_only_block else None
                if existing is not None:
                    existing.nat_lines.extend(block)
                    existing.raw_lines.extend(block)
                    for nat_line in block:
                        self._parse_nat_line(nat_line, line_number, owning_object=existing.name)
                    continue
                obj = self._parse_network_object(obj_name, block)
                self.config.network_objects.append(self._with_source_context(obj, line_number))
                if obj.extraction_status == "PARSE_ERROR":
                    self._record_diagnostic(
                        line_number, line, "Network object contains malformed or incomplete address syntax",
                        "object network", obj.name,
                    )
                for nat_line in obj.nat_lines:
                    self._parse_nat_line(nat_line, line_number, owning_object=obj.name)
                continue

            match = re.match(r"^object-group\s+network\s+(\S+)", line, re.IGNORECASE)
            if match:
                group = CiscoNetworkGroup(name=match.group(1))
                i += 1
                while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
                    sub = lines[i].strip()
                    sub_line_number = i + 1
                    group.raw_lines.append(sub)
                    parts = sub.split()
                    lower = sub.lower()
                    member = None
                    error = None
                    if lower.startswith("network-object"):
                        if len(parts) == 3 and parts[1].lower() == "host":
                            try:
                                address = ipaddress.ip_address(parts[2])
                                member = CiscoNetworkGroupMember(
                                    type="host", value=str(address), address_family=f"ipv{address.version}",
                                    raw=sub,
                                )
                            except ValueError:
                                alias = self._resolve_declared_name_alias(parts[2], sub_line_number)
                                if alias is not None:
                                    member = CiscoNetworkGroupMember(
                                        type="name_alias", value=parts[2], address_family=alias.address_family,
                                        raw=sub,
                                    )
                                else:
                                    error = f"Invalid host IP: {parts[2]}"
                        elif len(parts) == 3 and parts[1].lower() == "object":
                            member = CiscoNetworkGroupMember(type="network_object", value=parts[2], raw=sub)
                            group.members.append(parts[2])
                        elif len(parts) == 2 and ":" in parts[1]:
                            try:
                                network = ipaddress.IPv6Network(parts[1], strict=False)
                                member = CiscoNetworkGroupMember(
                                    type="inline_network", value=str(network), address_family="ipv6",
                                    raw=sub,
                                )
                            except ValueError:
                                error = f"Invalid IPv6 prefix: {parts[1]}"
                        elif len(parts) == 3:
                            try:
                                address = ipaddress.ip_address(parts[1])
                            except ValueError:
                                alias = self._resolve_declared_name_alias(parts[1], sub_line_number)
                                if alias is None:
                                    error = f"Invalid IPv4 network address: {parts[1]}"
                                elif alias.address_family != "ipv4" or ":" in parts[2]:
                                    error = "IPv4/IPv6 mismatch"
                                else:
                                    value = normalize_ipv4_network(alias.ip_address, parts[2])
                                    if value is None:
                                        error = f"Invalid IPv4 netmask: {parts[2]}"
                                    else:
                                        member = CiscoNetworkGroupMember(
                                            type="name_alias", value=parts[1], address_family="ipv4",
                                            raw=sub,
                                        )
                            else:
                                if address.version != 4 or ":" in parts[2]:
                                    error = "IPv4/IPv6 mismatch"
                                else:
                                    value = normalize_ipv4_network(parts[1], parts[2])
                                    if value is None:
                                        error = f"Invalid IPv4 netmask: {parts[2]}"
                                    else:
                                        member = CiscoNetworkGroupMember(
                                            type="inline_network", value=value, address_family="ipv4",
                                            raw=sub,
                                        )
                        else:
                            error = "Invalid network-object operand count or syntax"
                    elif lower.startswith("group-object"):
                        if len(parts) == 2:
                            member = CiscoNetworkGroupMember(type="network_group", value=parts[1], raw=sub)
                            group.members.append(parts[1])
                        else:
                            error = "Invalid group-object operand count or syntax"
                    elif lower.startswith("description "):
                        group.description = sub.split(maxsplit=1)[1]
                    else:
                        group.extraction_status = "PARTIAL"
                        group.requires_manual_review = True
                        group.raw_extra.setdefault("unmodeled_lines", []).append(sanitize_raw_text(sub))
                    if member is not None:
                        _mark_explicit(member, "type", "value")
                        if member.address_family:
                            _mark_explicit(member, "address_family")
                        group.member_entries.append(member)
                    if error:
                        group.extraction_status = "PARSE_ERROR"
                        group.requires_manual_review = True
                        group.review_reasons.append(error)
                        group.source_attributes.setdefault("invalid_members", []).append({"raw": sub, "reason": error})
                        self._record_diagnostic(sub_line_number, sub, error, "object-group network", group.name)
                    i += 1
                self.config.network_groups.append(self._with_source_context(group, line_number))
                continue

            match = re.match(r"^object\s+network-service\s+(\S+)", line, re.IGNORECASE)
            if match:
                obj = CiscoNetworkServiceObject(name=match.group(1))
                i += 1
                while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
                    sub = lines[i].strip()
                    obj.raw_lines.append(sub)
                    parts = sub.split()
                    if sub.lower().startswith("description "):
                        obj.description = sub.split(maxsplit=1)[1]
                    elif parts:
                        obj.members.append(sub)
                    i += 1
                obj.source_attributes["combined_address_service_semantics"] = True
                self.config.network_service_objects.append(self._with_source_context(obj, line_number))
                continue

            match = re.match(r"^object-group\s+network-service\s+(\S+)", line, re.IGNORECASE)
            if match:
                group = CiscoNetworkServiceObject(name=match.group(1))
                i += 1
                while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
                    sub = lines[i].strip()
                    group.raw_lines.append(sub)
                    if sub.lower().startswith("description "):
                        group.description = sub.split(maxsplit=1)[1]
                    else:
                        group.members.append(sub)
                    i += 1
                group.source_attributes["combined_address_service_semantics"] = True
                self.config.network_service_groups.append(self._with_source_context(group, line_number))
                continue

            match = re.match(r"^object-group\s+(protocol|icmp-type|user|security)\s+(\S+)", line, re.IGNORECASE)
            if match:
                group_type, group_name = match.group(1).lower(), match.group(2)
                group = CiscoNamedGroup(name=group_name, group_type=group_type)
                i += 1
                while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
                    sub = lines[i].strip()
                    group.raw_lines.append(sub)
                    if sub.lower().startswith("description "):
                        group.description = sub.split(maxsplit=1)[1]
                    else:
                        group.members.append(sub)
                        parts = sub.split()
                        if group_type == "protocol" and parts:
                            if parts[0].lower() == "protocol-object" and len(parts) == 2:
                                group.member_entries.append(CiscoNamedGroupMember(
                                    type="protocol", value=parts[1], raw=sub,
                                ))
                            elif parts[0].lower() == "group-object" and len(parts) == 2:
                                group.member_entries.append(CiscoNamedGroupMember(
                                    type="protocol_group", value=parts[1], raw=sub,
                                ))
                            else:
                                group.extraction_status = "PARSE_ERROR"
                                group.review_reasons.append("Malformed protocol-group member syntax")
                        elif group_type == "icmp-type" and parts:
                            if parts[0].lower() == "icmp-object" and len(parts) == 2:
                                group.member_entries.append(CiscoNamedGroupMember(
                                    type="icmp_type", value=parts[1], raw=sub,
                                ))
                            elif parts[0].lower() == "group-object" and len(parts) == 2:
                                group.member_entries.append(CiscoNamedGroupMember(
                                    type="icmp_group", value=parts[1], raw=sub,
                                ))
                            else:
                                group.extraction_status = "PARSE_ERROR"
                                group.review_reasons.append("Malformed ICMP-type-group member syntax")
                    i += 1
                target = {
                    "protocol": self.config.protocol_groups,
                    "icmp-type": self.config.icmp_type_groups,
                    "user": self.config.user_groups,
                    "security": self.config.security_groups,
                }[group_type]
                for member in group.member_entries:
                    _mark_explicit(member, "type", "value")
                target.append(self._with_source_context(group, line_number))
                continue

            match = re.match(r"^object\s+service\s+(\S+)", line, re.IGNORECASE)
            if match:
                obj = CiscoServiceObject(name=match.group(1))
                service_definitions = []
                i += 1
                while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
                    sub = lines[i].strip()
                    obj.raw_lines.append(sub)
                    if sub.lower().startswith("service "):
                        ports, error = parse_service_clause(sub.split()[1:])
                        if service_definitions:
                            obj.raw_extra.setdefault("superseded_service_commands", []).append(
                                sanitize_raw_text(service_definitions[-1])
                            )
                            obj.extraction_status = "PARTIAL"
                            obj.requires_manual_review = True
                            obj.review_reasons.append("Multiple service specifications were configured; the last command is authoritative")
                            self._record_diagnostic(i + 1, sub, "Multiple service specifications in one service object", "object service", obj.name, extraction_effect="PARTIAL")
                        service_definitions.append(sub)
                        obj.ports = ports
                        if error:
                            obj.extraction_status = "PARSE_ERROR"
                            obj.requires_manual_review = True
                    elif sub.lower().startswith("description "):
                        obj.description = sub.split(maxsplit=1)[1]
                    else:
                        obj.extraction_status = "PARTIAL"
                        obj.requires_manual_review = True
                    i += 1
                if not obj.ports:
                    obj.extraction_status = "PARSE_ERROR"
                    obj.requires_manual_review = True
                obj.source_attributes["raw_lines"] = obj.raw_lines
                self.config.service_objects.append(self._with_source_context(obj, line_number))
                if obj.extraction_status == "PARSE_ERROR":
                    self._record_diagnostic(line_number, line, "Service object contains malformed or missing service syntax", "object service", obj.name)
                continue

            match = re.match(r"^object-group\s+service\s+(\S+)(?:\s+(\S+))?", line, re.IGNORECASE)
            if match:
                group = CiscoServiceGroup(
                    name=match.group(1),
                    protocol=match.group(2).lower() if match.group(2) else None,
                )
                i += 1
                while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
                    sub = lines[i].strip()
                    group.raw_lines.append(sub)
                    parts = sub.split()
                    lower = sub.lower()
                    if lower.startswith("group-object ") and len(parts) >= 2:
                        group.members.append(parts[1])
                        group.member_entries.append(CiscoServiceGroupMember(
                            type="service_group", value=parts[1], raw=sub,
                        ))
                    elif lower.startswith("service-object object ") and len(parts) >= 3:
                        group.members.append(parts[2])
                        group.member_entries.append(CiscoServiceGroupMember(
                            type="service_object", value=parts[2], raw=sub,
                        ))
                    elif lower.startswith("service-object "):
                        ports, error = parse_service_clause(parts[1:])
                        group.service_objects.extend(ports)
                        for port in ports:
                            group.member_entries.append(CiscoServiceGroupMember(
                                type="inline_service", protocol=port.protocol,
                                source=port.source, destination=port.destination,
                                icmp_type=port.icmp_type, icmp_code=port.icmp_code, raw=sub,
                            ))
                        if error:
                            group.extraction_status = "PARSE_ERROR"
                            group.requires_manual_review = True
                            group.review_reasons.append(error)
                    elif lower.startswith("port-object "):
                        if not group.protocol:
                            group.extraction_status = "PARTIAL"
                            group.requires_manual_review = True
                            group.review_reasons.append("port-object requires a declared service-group protocol")
                            group.member_entries.append(CiscoServiceGroupMember(
                                type="port_object", raw=sub,
                            ))
                        else:
                            pseudo = [group.protocol, "destination", *parts[1:]]
                            ports, error = parse_service_clause(pseudo)
                            group.service_objects.extend(ports)
                            for port in ports:
                                group.member_entries.append(CiscoServiceGroupMember(
                                    type="port_object", protocol=port.protocol,
                                    destination=port.destination, raw=sub,
                                ))
                            if error:
                                group.extraction_status = "PARSE_ERROR"
                                group.requires_manual_review = True
                                group.review_reasons.append(error)
                    elif lower.startswith("description "):
                        group.description = sub.split(maxsplit=1)[1]
                    else:
                        group.extraction_status = "PARTIAL"
                        group.requires_manual_review = True
                    i += 1
                for member in group.member_entries:
                    _mark_explicit(member, "type")
                    for field in ("value", "protocol", "source", "destination", "icmp_type", "icmp_code"):
                        if getattr(member, field) is not None:
                            _mark_explicit(member, field)
                self.config.service_groups.append(self._with_source_context(group, line_number))
                if group.extraction_status == "PARSE_ERROR":
                    self._record_diagnostic(line_number, line, "Service group contains malformed service syntax", "object-group service", group.name)
                group.source_attributes["raw_lines"] = group.raw_lines
                continue

            match = re.match(r"^time-range\s+(\S+)", line, re.IGNORECASE)
            if match:
                schedule = CiscoTimeRange(name=match.group(1))
                i += 1
                while i < len(lines) and bool(lines[i][:1].isspace()) and not lines[i].strip().startswith("!"):
                    sub = lines[i].strip()
                    schedule.raw_lines.append(sub)
                    parts = sub.split()
                    lower_parts = [part.lower() for part in parts]
                    if lower_parts and lower_parts[0] == "absolute":
                        clause, error = self._parse_time_range_absolute_clause(sub, len(schedule.clauses) + 1)
                        schedule.clauses.append(clause)
                        if error:
                            schedule.extraction_status = "PARSE_ERROR"
                            schedule.requires_manual_review = True
                            schedule.review_reasons.append(error)
                    elif lower_parts and lower_parts[0] == "periodic":
                        clause, error = self._parse_time_range_periodic_clause(sub, len(schedule.clauses) + 1)
                        schedule.clauses.append(clause)
                        if error:
                            schedule.extraction_status = "PARSE_ERROR"
                            schedule.requires_manual_review = True
                            schedule.review_reasons.append(error)
                    else:
                        schedule.extraction_status = "PARTIAL"
                        schedule.requires_manual_review = True
                        schedule.review_reasons.append(f"Unmodeled time-range clause: {sub}")
                        schedule.raw_extra.setdefault("unmodeled_lines", []).append(sanitize_raw_text(sub))
                    i += 1
                schedule.source_attributes["clauses"] = [item.model_dump() for item in schedule.clauses]
                self.config.time_ranges.append(self._with_source_context(schedule, line_number))
                if schedule.extraction_status == "PARSE_ERROR":
                    self._record_diagnostic(line_number, line, "; ".join(schedule.review_reasons), "time-range", schedule.name)
                continue

            if line.lower().startswith("access-list "):
                parts = line.split()
                remark_index = 2 + (2 if len(parts) > 4 and parts[2].lower() == "line" and parts[3].isdigit() else 0)
                if len(parts) > remark_index and parts[remark_index].lower() == "remark":
                    acl_name = parts[1]
                    sequence = int(parts[3]) if remark_index == 4 else None
                    remark = CiscoACLRemark(name=f"{acl_name}:{line_number}", acl_name=acl_name,
                                             sequence=sequence, source_order=line_number,
                                             remark=" ".join(parts[remark_index + 1:]), raw_line=sanitize_raw_text(line),
                                             explicit_fields={"acl_name", "remark", "source_order"} | ({"sequence"} if sequence is not None else set()))
                    self.config.acl_remarks.append(self._with_source_context(remark, line_number))
                    i += 1
                    continue
                rule, error = parse_acl_line(line, line_number, remarks)
                if rule:
                    self.config.access_rules.append(self._with_source_context(rule, line_number))
                    if rule.extraction_status == "PARSE_ERROR":
                        self._record_diagnostic(line_number, line, "; ".join(rule.review_reasons), "access-list", rule.acl_name)
                if error:
                    if error.startswith("Unsupported ACL type"):
                        self._record_unsupported(line_number, line, error)
                    else:
                        self._record_diagnostic(line_number, line, error, "access-list")
                i += 1
                continue
            if line.lower().startswith("access-group "):
                binding = parse_acl_binding(line, line_number)
                if binding:
                    self.config.acl_bindings.append(self._with_source_context(binding, line_number))
                else:
                    self._record_diagnostic(line_number, line, "Malformed access-group binding", "access-group")
                i += 1
                continue
            consumer_patterns = (
                (r"^crypto\s+map\s+\S+\s+\S+\s+match\s+address\s+(\S+)", "crypto-map"),
                (r"^match\s+access-list\s+(\S+)", "class-map"),
                (r"^capture\s+\S+\s+.*\baccess-list\s+(\S+)", "capture"),
                (r"^aaa\s+.*\bmatch\s+(\S+)", "aaa"),
            )
            consumer_kind = next((kind for pattern, kind in consumer_patterns
                                  if re.match(pattern, line, re.IGNORECASE)), None)
            if consumer_kind:
                self._record_unsupported(line_number, line, f"{consumer_kind} ACL consumer is preserved as extract-only")
                i += 1
                continue
            if line.lower().startswith("nat "):
                self._parse_nat_line(line, line_number)
                i += 1
                continue
            if line.lower().startswith(("route ", "ipv6 route ")):
                route, error = self._parse_route_line(line, line_number=line_number)
                if route:
                    self.config.static_routes.append(self._with_source_context(route, line_number))
                if error:
                    self._record_diagnostic(line_number, line, error, "ipv6 route" if line.lower().startswith("ipv6") else "route")
                i += 1
                continue
            route_map_match = re.match(r"^route-map\s+(\S+)\s+(permit|deny)\s+(\d+)$", line, re.IGNORECASE)
            if route_map_match:
                i = self._parse_route_map_block(lines, i, line_number, line, route_map_match)
                continue

            global_mtu = re.fullmatch(r"mtu\s+(\S+)\s+(\d+)", line, re.I) if not raw[:1].isspace() else None
            if global_mtu:
                pending_global_mtu.append({
                    "target": global_mtu.group(1), "value": int(global_mtu.group(2)),
                    "line_number": line_number, "raw_command": sanitize_raw_text(line),
                    "source_context": self._line_contexts.get(line_number),
                })
                i += 1
                continue
            if not raw[:1].isspace() and re.match(r"^(?:class-map|policy-map|tcp-map)\b", line, re.IGNORECASE):
                i += 1
                while i < len(lines) and lines[i][:1].isspace() and not lines[i].strip().startswith("!"):
                    i += 1
                continue
            if not raw[:1].isspace() and line.lower().startswith("service-policy"):
                i += 1
                continue
            if not raw[:1].isspace() and re.match(r"^(?:router\s+\S+|sla\s+monitor\s+\d+)\b", line, re.IGNORECASE):
                i += 1
                while i < len(lines) and lines[i][:1].isspace() and not lines[i].strip().startswith("!"):
                    i += 1
                continue
            self._record_unsupported(line_number, line, "No Cisco ASA extraction handler")
            i += 1
        reconcile_acl_object_service_operands(self.config)
        handled_line_numbers = self._parse_source_only_records(lines)
        self.config.unsupported_commands = [item for item in self.config.unsupported_commands
            if not (item.get("reason") == "No Cisco ASA extraction handler"
                    and item.get("line_number") in handled_line_numbers)]
        self.config.unsupported_commands = [item for item in self.config.unsupported_commands
            if not (item.get("reason") == "crypto-map ACL consumer is preserved as extract-only"
                    and self._crypto_map_acl_is_typed(item))]
        for command in pending_global_mtu:
            candidates = [item for item in self.config.interfaces
                          if getattr(item, "source_context", None) == command["source_context"]
                          and command["target"].casefold() in {item.name.casefold(), (item.nameif or "").casefold()}]
            if len(candidates) == 1:
                interface = candidates[0]
                if interface.mtu is not None and interface.mtu != command["value"]:
                    interface.source_attributes.setdefault("mtu_history", []).append(interface.mtu)
                interface.mtu = command["value"]
                interface.source_attributes.setdefault("global_mtu_commands", []).append(command["raw_command"])
                _mark_explicit(interface, "mtu")
                interface.source_attributes.setdefault("mtu_source_history", []).append(command)
            else:
                self._record_unsupported(command["line_number"], command["raw_command"], "Global MTU target is unresolved or ambiguous")
        return self.config

    def _crypto_map_acl_is_typed(self, item: Dict[str, Any]) -> bool:
        match = re.fullmatch(
            r"crypto\s+map\s+(\S+)\s+(\d+)\s+match\s+address\s+(\S+)",
            str(item.get("raw_line", "")), re.IGNORECASE,
        )
        return bool(match and any(
            row.name == match.group(1) and row.sequence == int(match.group(2))
            and row.acl_name == match.group(3)
            and row.source_context == item.get("source_context")
            for row in self.config.crypto_maps
        ))


    def _parse_class_map_block(self, lines: List[str], index: int) -> CiscoClassMap:
        from .parser_mpf import _parse_class_map_block
        return _parse_class_map_block(self, lines, index)

    def _parse_policy_map_block(self, lines: List[str], index: int) -> CiscoPolicyMap:
        from .parser_mpf import _parse_policy_map_block
        return _parse_policy_map_block(self, lines, index)

    def _parse_mpf_action(self, section: CiscoPolicyMapClass, line: str, line_number: int) -> None:
        from .parser_mpf import _parse_mpf_action
        return _parse_mpf_action(self, section, line, line_number)

    def _parse_connection_action(self, section: Any, line: str, line_number: int) -> CiscoMPFConnectionAction:
        from .parser_mpf import _parse_connection_action
        return _parse_connection_action(self, section, line, line_number)

    def _parse_police_action(self, section: Any, line: str, line_number: int) -> CiscoMPFPoliceAction:
        from .parser_mpf import _parse_police_action
        return _parse_police_action(self, section, line, line_number)

    def _parse_tcp_map_block(self, lines: List[str], index: int) -> CiscoTCPMap:
        from .parser_mpf import _parse_tcp_map_block
        return _parse_tcp_map_block(self, lines, index)

    def _parse_service_policy_line(self, line: str, line_number: int) -> CiscoServicePolicy:
        from .parser_mpf import _parse_service_policy_line
        return _parse_service_policy_line(self, line, line_number)

    def _parse_threat_detection(self, line: str, line_number: int) -> CiscoConnectionControl:
        from .parser_mpf import _parse_threat_detection
        return _parse_threat_detection(self, line, line_number)

    def _parse_dhcpd_command(self, line: str, line_number: int) -> None:
        from .parser_mpf import _parse_dhcpd_command
        return _parse_dhcpd_command(self, line, line_number)




    @staticmethod
    def _validate_time_range_clock(value: str) -> bool:
        from .parser_handlers.objects import _validate_time_range_clock
        return _validate_time_range_clock(value)

    @staticmethod
    def _normalize_time_range_days(values: List[str]) -> Optional[List[str]]:
        from .parser_handlers.objects import _normalize_time_range_days
        return _normalize_time_range_days(values)

    @classmethod
    def _parse_time_range_absolute_clause(cls, raw: str, source_order: int) -> Tuple[CiscoTimeRangeClause, Optional[str]]:
        from .parser_handlers.objects import _parse_time_range_absolute_clause
        return _parse_time_range_absolute_clause(raw, source_order)

    @classmethod
    def _parse_time_range_periodic_clause(cls, raw: str, source_order: int) -> Tuple[CiscoTimeRangeClause, Optional[str]]:
        from .parser_handlers.objects import _parse_time_range_periodic_clause
        return _parse_time_range_periodic_clause(raw, source_order)


