from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from fwmigrate.vendors.cisco_asa.acl_parser import parse_acl_binding, reconcile_acl_object_service_operands
from fwmigrate.vendors.cisco_asa.model.address import CiscoNetworkObject
from fwmigrate.vendors.cisco_asa.model.context import CiscoMultiContextSystem
from fwmigrate.vendors.cisco_asa.model.dhcp import CiscoDHCPServer
from fwmigrate.vendors.cisco_asa.model.diagnostics import CiscoDiagnostic
from fwmigrate.vendors.cisco_asa.model.failover import CiscoFailoverConfig
from fwmigrate.vendors.cisco_asa.model.management import CiscoConnectionControl, CiscoDNSServerGroup, CiscoDNSSettings, CiscoHTTPServerConfig, CiscoSystemSettings
from fwmigrate.vendors.cisco_asa.model.mpf import CiscoClassMap, CiscoMPFConnectionAction, CiscoMPFPoliceAction, CiscoPolicyMap, CiscoPolicyMapClass, CiscoServicePolicy, CiscoTCPMap
from fwmigrate.vendors.cisco_asa.model.schedule import CiscoTimeRangeClause
from fwmigrate.vendors.cisco_asa.model.source import CiscoASAConfig
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from .evaluators import _mark_explicit
from .evaluators.management import ManagementEvaluator
from .evaluators.routing import RoutingEvaluator
from .evaluators.nat import NATEvaluator
from .evaluators.identity import IdentityEvaluator
from .evaluators.vpn import VPNEvaluator
from .evaluators.contexts import ContextsEvaluator
from .evaluators.interfaces import InterfaceEvaluator, _parse_interface_header
from .parser_handlers.acl import (
    apply_global_mtu_commands,
    match_acl_consumer,
    parse_access_group_statement,
    parse_access_list_statement,
    parse_zone_block,
)
from .parser_handlers.objects import (
    parse_network_group_block,
    parse_object_network_block,
    parse_time_range_block,
)
from .parser_handlers.services import (
    parse_named_group_block,
    parse_network_service_block,
    parse_service_group_block,
    parse_service_object_block,
)
from .parser_handlers.security_settings import parse_security_setting
from .parser_handlers.telemetry import parse_flow_export_destination
from .parser_handlers.inspection import parse_regex_definition
from .parser_handlers.pppoe import parse_vpdn_setting
from .parser_handlers.call_home import parse_call_home_block


class CiscoASAParser(InterfaceEvaluator, ManagementEvaluator, RoutingEvaluator, NATEvaluator, IdentityEvaluator, VPNEvaluator, ContextsEvaluator):
    """Deterministic offline parser for Cisco ASA running configuration."""

    def __init__(
        self,
        content: str,
        zone_mapping: Optional[Dict[str, str]] = None,
        *,
        lines: Optional[List[str]] = None,
        line_contexts: Optional[Dict[int, Optional[str]]] = None,
    ):
        self.raw_lines = list(lines) if lines is not None else content.splitlines()
        self.zone_mapping = zone_mapping or {}
        self.config = CiscoASAConfig()
        self._nat_section_counts: Dict[str, int] = {}
        self._line_contexts: Dict[int, Optional[str]] = dict(line_contexts) if line_contexts is not None else {}
        self._has_precomputed_contexts = line_contexts is not None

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
        if not self._has_precomputed_contexts:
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

            if not raw[:1].isspace():
                if line.lower() == "call-home":
                    i = parse_call_home_block(self, lines, i)
                    continue
                if (parse_security_setting(self, line, line_number)
                        or parse_flow_export_destination(self, line, line_number)
                        or parse_regex_definition(self, line, line_number)
                        or parse_vpdn_setting(self, line, line_number)):
                    i += 1
                    continue

            if self._parse_additional_source_setting(line, line_number):
                i += 1
                continue

            # no is stateful Cisco syntax, not a textual inverse. Only forms
            # with an unambiguous final-state meaning are applied here.
            if line.lower().startswith("no "):
                if re.match(r"^no\s+(?:logging|snmp-server)(?:\s|$)", line, re.I):
                    self._parse_management_command(line, line_number)
                    i += 1
                    continue
                if re.match(r"^no\s+(?:ssh|http|telnet)\s+\S+\s+\S+", line, re.I):
                    self._parse_management_command(line, line_number)
                    i += 1
                    continue
                if re.match(r"^no\s+dhcpd\s+(?:enable|address|dns|domain|lease|wins|ping_timeout|auto_config|update)(?:\s|$)", line, re.I):
                    self._parse_dhcpd_command(line, line_number)
                    i += 1
                    continue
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
                i = parse_zone_block(self, lines, i, line, line_number, zone_match.group(1))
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
                i = parse_object_network_block(self, lines, i, line, line_number, match.group(1))
                continue

            match = re.match(r"^object-group\s+network\s+(\S+)", line, re.IGNORECASE)
            if match:
                i = parse_network_group_block(self, lines, i, line_number, match.group(1))
                continue

            match = re.match(r"^object\s+network-service\s+(\S+)", line, re.IGNORECASE)
            if match:
                i = parse_network_service_block(self, lines, i, line_number, match.group(1), is_group=False)
                continue

            match = re.match(r"^object-group\s+network-service\s+(\S+)", line, re.IGNORECASE)
            if match:
                i = parse_network_service_block(self, lines, i, line_number, match.group(1), is_group=True)
                continue

            match = re.match(r"^object-group\s+(protocol|icmp-type|user|security)\s+(\S+)", line, re.IGNORECASE)
            if match:
                i = parse_named_group_block(self, lines, i, line_number, match.group(1).lower(), match.group(2))
                continue

            match = re.match(r"^object\s+service\s+(\S+)", line, re.IGNORECASE)
            if match:
                i = parse_service_object_block(self, lines, i, line, line_number, match.group(1))
                continue

            match = re.match(r"^object-group\s+service\s+(\S+)(?:\s+(\S+))?", line, re.IGNORECASE)
            if match:
                i = parse_service_group_block(self, lines, i, line, line_number, match.group(1), match.group(2))
                continue

            match = re.match(r"^time-range\s+(\S+)", line, re.IGNORECASE)
            if match:
                i = parse_time_range_block(self, lines, i, line, line_number, match.group(1))
                continue

            if line.lower().startswith("access-list "):
                parse_access_list_statement(self, line, line_number, remarks)
                i += 1
                continue
            if line.lower().startswith("access-group "):
                parse_access_group_statement(self, line, line_number)
                i += 1
                continue
            if match_acl_consumer(self, line, line_number):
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
            if not (item.get("reason") in {"No Cisco ASA extraction handler", "Negated Cisco ASA command is preserved as source-only state"}
                    and item.get("line_number") in handled_line_numbers)]
        self.config.unsupported_commands = [item for item in self.config.unsupported_commands
            if not (item.get("reason") == "crypto-map ACL consumer is preserved as extract-only"
                    and self._crypto_map_acl_is_typed(item))]
        apply_global_mtu_commands(self, pending_global_mtu)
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


