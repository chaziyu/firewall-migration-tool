"""Cisco ASA source-only VPN record handlers."""

from __future__ import annotations

import ipaddress
import re
import shlex
from typing import List

from fwmigrate.vendors.cisco_asa.model.identity import CiscoCommandPrivilege
from fwmigrate.vendors.cisco_asa.model.vpn import CiscoCryptoGlobalSetting, CiscoDynamicAccessPolicy, CiscoGroupPolicy, CiscoIKEPolicy, CiscoIKEv2Proposal, CiscoIPsecProfile, CiscoIPsecTransformSet, CiscoTunnelGroup, CiscoVPNAddressAssignment, CiscoVPNAddressPool, CiscoVPNPortalEntry, CiscoWCCPSetting, CiscoWebVPNConfig
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from .. import _mark_explicit
from .global_settings import parse_legacy_crypto_setting, parse_trustpool_policy




def _parse_source_only_records(self, lines: List[str]) -> set[int]:
    """Capture ASA VPN, AAA, and MPF syntax without guessing target semantics."""
    handled_line_numbers: set[int] = set()

    def handled_block(start: int) -> List[str]:
        children: List[str] = []
        index = start + 1
        while index < len(lines) and lines[index][:1].isspace() and not lines[index].strip().startswith("!"):
            children.append(lines[index].strip())
            index += 1
        mark_handled(start, index)
        return children

    def mark_handled(start: int, end: int) -> None:
        handled_line_numbers.update(range(start + 1, end + 1))

    for index, raw in enumerate(lines):
        line = raw.strip()
        if not line or line.startswith(("!", ":")):
            continue
        lower = line.lower()
        if not raw[:1].isspace() and parse_legacy_crypto_setting(self, line, index + 1):
            mark_handled(index, index + 1)
            continue
        # Look ahead only for block handlers. Scanning every group member
        # repeatedly walks the remaining members.
        if lower == "webvpn":
            children = handled_block(index)
            context = self._line_contexts.get(index + 1)
            item = next((record for record in self.config.webvpn_configs if record.source_context == context), None)
            if item is None:
                item = self._with_source_context(CiscoWebVPNConfig(name="webvpn", extraction_status="PARTIAL"), index + 1)
                self.config.webvpn_configs.append(item)
            if self.config.webvpn is None:
                self.config.webvpn = item
            item.raw_lines.append(sanitize_raw_text(line))
            hsts_indent = None
            cache_indent = None
            for child_index, child in enumerate(children, index + 1):
                safe = sanitize_raw_text(child)
                item.raw_lines.append(safe)
                parts = child.split()
                child_lower = child.lower()
                raw_child = lines[child_index]
                indent = len(raw_child) - len(raw_child.lstrip())
                if hsts_indent is not None and indent <= hsts_indent:
                    hsts_indent = None
                if cache_indent is not None and indent <= cache_indent:
                    cache_indent = None
                if child_lower == "cache":
                    cache_indent = indent
                    continue
                if cache_indent is not None and child_lower in {"disable", "no disable"}:
                    item.cache_enabled = child_lower == "no disable"
                    _mark_explicit(item, "cache_enabled")
                    continue
                if len(parts) == 2 and parts[0].lower() == "error-recovery" and parts[1].lower() in {"enable", "disable"}:
                    item.error_recovery_enabled = parts[1].lower() == "enable"
                    _mark_explicit(item, "error_recovery_enabled")
                    continue
                if len(parts) == 3 and [p.lower() for p in parts[:2]] == ["customization", "value"]:
                    item.customization = parts[2]
                    _mark_explicit(item, "customization")
                    continue
                if child_lower in {"anyconnect-essentials", "no anyconnect-essentials"}:
                    item.anyconnect_essentials = child_lower == "anyconnect-essentials"
                    _mark_explicit(item, "anyconnect_essentials")
                    continue
                if child_lower == "hsts":
                    hsts_indent = indent
                    continue
                if child_lower == "no hsts":
                    hsts_indent = None
                    item.hsts_enabled = False
                    _mark_explicit(item, "hsts_enabled")
                    continue
                if hsts_indent is not None:
                    if child_lower in {"enable", "disable", "no enable"}:
                        item.hsts_enabled = child_lower == "enable"
                        _mark_explicit(item, "hsts_enabled")
                        continue
                    if len(parts) == 2 and parts[0].lower() == "max-age" and parts[1].isdigit():
                        item.hsts_max_age = int(parts[1])
                        _mark_explicit(item, "hsts_max_age")
                        continue
                    if child_lower in {"include-sub-domains", "no include-sub-domains"}:
                        item.hsts_include_sub_domains = child_lower == "include-sub-domains"
                        _mark_explicit(item, "hsts_include_sub_domains")
                        continue
                    if child_lower in {"preload", "no preload"}:
                        item.hsts_preload = child_lower == "preload"
                        _mark_explicit(item, "hsts_preload")
                        continue
                    hsts_indent = None
                if len(parts) >= 2 and parts[0].lower() == "enable":
                    self._append_unique(item.enabled_interfaces, parts[1:])
                    _mark_explicit(item, "enabled_interfaces")
                elif [p.lower() for p in parts[:2]] in (["tunnel-group-list", "enable"], ["tunnel-group-list", "disable"]):
                    item.tunnel_group_list = parts[1].lower() == "enable"
                    _mark_explicit(item, "tunnel_group_list")
                elif len(parts) >= 2 and parts[0].lower() in {"anyconnect", "svc"}:
                    (item.client_profiles if "profile" in parts[1].lower() else item.client_images).append(" ".join(parts[1:]))
                elif parts and parts[0].lower() in {"certificate", "trust-point", "trustpoint"}:
                    item.trustpoint_references.extend(parts[1:])
                else:
                    item.raw_extra.setdefault("unmodeled_lines", []).append(safe)
            continue
        elif lower.startswith(("vpn-addr-assign ", "no vpn-addr-assign ")):
            mark_handled(index, index + 1)
            parts = line.split()
            negated = parts[0].lower() == "no"
            offset = 1 if negated else 0
            if len(parts) > offset + 1:
                context = self._line_contexts.get(index + 1)
                item = next((record for record in self.config.vpn_address_assignments if record.source_context == context), None)
                if item is None:
                    item = self._with_source_context(CiscoVPNAddressAssignment(name="vpn-addr-assign"), index + 1)
                    self.config.vpn_address_assignments.append(item)
                if self.config.vpn_address_assignment is None:
                    self.config.vpn_address_assignment = item
                method = parts[offset + 1].lower()
                if method in {"aaa", "dhcp", "local"}:
                    setattr(item, f"{method}_enabled", not negated)
                    _mark_explicit(item, f"{method}_enabled")
                    if not negated and method == "local" and len(parts) == offset + 4 and parts[offset + 2].lower() == "reuse-delay" and parts[offset + 3].isdigit():
                        item.reuse_delay = int(parts[offset + 3]); _mark_explicit(item, "reuse_delay")
                    elif not negated and method == "local" and len(parts) > offset + 2 and not (len(parts) == offset + 4 and parts[offset + 2].lower() == "reuse-delay"):
                        item.raw_extra.setdefault("unmodeled_lines", []).append(sanitize_raw_text(line))
                else:
                    item.raw_extra.setdefault("unmodeled_lines", []).append(sanitize_raw_text(line))
                item.raw_lines.append(sanitize_raw_text(line))
            continue
        elif lower.startswith("privilege "):
            match = re.fullmatch(r"privilege\s+(cmd|show|clear)\s+level\s+(\d+)\s+(?:mode\s+(\S+)\s+)?command\s+(.+)", line, re.I)
            if match:
                mark_handled(index, index + 1)
                form, level, mode_scope, command_text = match.groups()
                level_value = int(level)
                record = CiscoCommandPrivilege(
                    name=f"privilege:{index + 1}", privilege_level=level_value,
                    command_form=form.lower(), command=command_text,
                    cli_mode=mode_scope or None, raw_line=sanitize_raw_text(line),
                    raw_lines=[sanitize_raw_text(line)], source_order=index + 1,
                    explicit_fields={"privilege_level", "command_form", "command", *(('cli_mode',) if mode_scope else ())},
                    extraction_status="EXTRACTED" if 0 <= level_value <= 15 else "PARSE_ERROR",
                )
                if not 0 <= level_value <= 15:
                    record.review_reasons.append("Privilege level must be between 0 and 15")
                self.config.command_privileges.append(self._with_source_context(record, index + 1))
            else:
                self._record_unsupported(index + 1, line, "Malformed privilege command")
            continue
        elif (re.match(r"^track\s+\d+\s+", lower) or re.match(r"^sla\s+monitor\s+\d+\b", lower)
              or re.match(r"^router\s+\S+", lower)):
            children = handled_block(index)
            self._parse_routing_source_only(line, index, children)
        elif re.match(r"^crypto\s+ikev[12]\s+policy\s+\d+", lower):
            children = handled_block(index)
            match = re.match(r"^crypto\s+(ikev[12])\s+policy\s+(\d+)", line, re.IGNORECASE)
            self.config.ike_policies.append(self._with_source_context(CiscoIKEPolicy(
                name=f"{match.group(1)}:{match.group(2)}", version=match.group(1),
                number=int(match.group(2)), raw_lines=[line, *children],
                explicit_fields={"version", "number"},
                extraction_status="EXTRACTED", requires_manual_review=False,
                source_attributes={"raw_command": line, "subcommands": children},
            ), index + 1))
            self._parse_ike_child(self.config.ike_policies[-1], children, index + 1)
        elif re.match(r"^crypto\s+ipsec\s+profile\s+\S+", lower):
            children = handled_block(index)
            name = line.split()[3]
            record = CiscoIPsecProfile(name=name, raw_lines=[sanitize_raw_text(line)], source_attributes={"raw_command": sanitize_raw_text(line)})
            for child in children:
                parts = child.split()
                lowered = [part.lower() for part in parts]
                if lowered[:3] == ["set", "ikev1", "transform-set"] and len(parts) > 3:
                    self._append_unique(record.ikev1_transform_sets, parts[3:])
                    _mark_explicit(record, "ikev1_transform_sets")
                elif lowered[:3] == ["set", "ikev2", "ipsec-proposal"] and len(parts) > 3:
                    self._append_unique(record.ikev2_ipsec_proposals, parts[3:])
                    _mark_explicit(record, "ikev2_ipsec_proposals")
                elif lowered[:2] == ["set", "pfs"] and len(parts) > 2:
                    record.pfs = " ".join(parts[2:])
                    _mark_explicit(record, "pfs")
                elif lowered[:3] == ["set", "security-association", "lifetime"] and len(parts) == 5 and parts[3].lower() in {"seconds", "kilobytes"} and (parts[4].isdigit() or (parts[3].lower() == "kilobytes" and parts[4].lower() == "unlimited")):
                    field = f"sa_lifetime_{parts[3].lower()}"
                    value = "unlimited" if parts[4].lower() == "unlimited" else int(parts[4])
                    setattr(record, field, value)
                    _mark_explicit(record, field)
                elif lowered[:2] == ["set", "trustpoint"] and len(parts) == 3:
                    record.trustpoint = parts[2]
                    _mark_explicit(record, "trustpoint")
                elif lowered == ["responder-only"]:
                    record.responder_only = True
                    _mark_explicit(record, "responder_only")
                else:
                    safe_child = sanitize_raw_text(child)
                    record.raw_lines.append(safe_child)
                    record.raw_extra.setdefault("unmodeled_lines", []).append(safe_child)
                    record.extraction_status = "PARTIAL"
                    record.requires_manual_review = True
                    record.review_reasons.append("Unsupported IPsec profile child syntax")
            self.config.ipsec_profiles.append(self._with_source_context(record, index + 1))
        elif re.match(r"^crypto\s+ipsec\s+ikev2\s+ipsec-proposal\s+\S+", lower):
            children = handled_block(index)
            match = re.match(r"^crypto\s+ipsec\s+ikev2\s+ipsec-proposal\s+(\S+)", line, re.I)
            record = CiscoIKEv2Proposal(
                name=match.group(1), raw_lines=[sanitize_raw_text(line), *map(sanitize_raw_text, children)],
                source_attributes={"raw_command": line}, extraction_status="EXTRACTED",
                requires_manual_review=False, explicit_fields={"name"},
            )
            for child in children:
                parts = child.split()
                if len(parts) >= 3 and parts[0].lower() == "protocol" and parts[1].lower() == "esp":
                    targets = {"encryption": record.encryption_algorithms, "integrity": record.integrity_algorithms, "prf": record.prf_algorithms}
                    positions = [(pos, targets[parts[pos].lower()]) for pos in range(2, len(parts)) if parts[pos].lower() in targets]
                    for pos, target in positions:
                        end = next((next_pos for next_pos, _ in positions if next_pos > pos), len(parts))
                        self._append_unique(target, parts[pos + 1:end])
                        _mark_explicit(record, {
                            "encryption": "encryption_algorithms",
                            "integrity": "integrity_algorithms",
                            "prf": "prf_algorithms",
                        }[parts[pos].lower()])
                    if positions and all(
                        (positions[n + 1][0] if n + 1 < len(positions) else len(parts)) > pos + 1
                        for n, (pos, _) in enumerate(positions)
                    ):
                        continue
                if parts and parts[0].lower() == "group" and len(parts) > 1:
                    self._append_unique(record.dh_groups, parts[1:])
                    _mark_explicit(record, "dh_groups")
                    continue
                record.extraction_status = "PARTIAL"
                record.requires_manual_review = True
                record.raw_extra.setdefault("unmodeled_lines", []).append(sanitize_raw_text(child))
                record.review_reasons.append("Unsupported IKEv2 proposal child syntax")
            self.config.ikev2_proposals.append(self._with_source_context(record, index + 1))
        elif lower == "crypto ca trustpool policy":
            parse_trustpool_policy(self, line, handled_block(index), index + 1)
        elif re.match(r"^crypto\s+ca\s+trustpoint\s+\S+", lower):
            handled_block(index)
            name = line.split()[3]
            if name not in self.config.trustpoints:
                self.config.trustpoints.append(name)
        elif re.match(r"^crypto\s+ipsec\s+(?:ikev[12]\s+)?transform-set\s+\S+", lower):
            children = handled_block(index)
            match = re.match(r"^crypto\s+ipsec\s+(?:ikev[12]\s+)?transform-set\s+(\S+)\s*(.*)$", line, re.I)
            values = match.group(2).split()
            source_context = self._line_contexts.get(index + 1)
            if values[:1] == ["mode"]:
                record = next((item for item in reversed(self.config.ipsec_transform_sets)
                               if item.name == match.group(1) and item.source_context == source_context), None)
                if record is not None and len(values) == 2:
                    record.mode = values[1]
                    record.raw_lines.append(sanitize_raw_text(line))
                    _mark_explicit(record, "mode")
                    continue
            self.config.ipsec_transform_sets.append(self._with_source_context(CiscoIPsecTransformSet(
                name=match.group(1), encryption=values[0] if values else None,
                authentication=" ".join(values[1:]) or None, raw_line=sanitize_raw_text(line),
                raw_lines=[sanitize_raw_text(line)],
                extraction_status="EXTRACTED",
                explicit_fields=({"encryption"} if values else set()) | ({"authentication"} if len(values) > 1 else set()),
                source_attributes={"raw_command": line}), index + 1))
            record = self.config.ipsec_transform_sets[-1]
            for child in children:
                if child.lower().startswith("mode "):
                    record.mode = child.split(maxsplit=1)[1]
                    _mark_explicit(record, "mode")
                else:
                    record.raw_extra.setdefault("unmodeled_lines", []).append(sanitize_raw_text(child))
            if not values:
                record.extraction_status = "PARSE_ERROR"
                record.requires_manual_review = True
        elif re.match(r"^crypto\s+dynamic-map\s+", lower):
            mark_handled(index, index + 1)
            self._parse_crypto_map_line(line, index + 1, True)
        elif lower.startswith("crypto map "):
            mark_handled(index, index + 1)
            self._parse_crypto_map_line(line, index + 1)
        elif lower.startswith("ip local pool "):
            mark_handled(index, index + 1)
            parts = line.split()
            record = CiscoVPNAddressPool(name=parts[3] if len(parts) > 3 else "unknown", raw_line=sanitize_raw_text(line), raw_lines=[sanitize_raw_text(line)], source_attributes={"raw_command": line})
            range_parts = parts[4].split("-", 1) if len(parts) > 4 else []
            if len(range_parts) == 2 and range_parts[0] and range_parts[1]:
                record.start, record.end = range_parts
                _mark_explicit(record, "start", "end")
                if len(parts) == 7 and parts[5].lower() == "mask":
                    record.mask = parts[6]
                    _mark_explicit(record, "mask")
                elif len(parts) != 5:
                    record.extraction_status = "PARSE_ERROR"
                    record.requires_manual_review = True
                    record.raw_extra["unparsed_tokens"] = parts[5:]
                    self._record_diagnostic(index + 1, line, "Malformed VPN address pool options", "ip local pool", record.name)
                try:
                    start, end = ipaddress.IPv4Address(record.start), ipaddress.IPv4Address(record.end)
                    mask = ipaddress.IPv4Address(record.mask) if record.mask else None
                    prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen if mask else None
                    if int(start) > int(end) or (prefix is not None and prefix in {31, 32}):
                        raise ValueError
                    record.address_family = "ipv4"
                except ValueError:
                    record.extraction_status = "PARSE_ERROR"
                    record.requires_manual_review = True
                    self._record_diagnostic(index + 1, line, "Malformed VPN address pool", "ip local pool", record.name)
            else:
                record.extraction_status = "PARSE_ERROR"
                record.requires_manual_review = True
                self._record_diagnostic(index + 1, line, "Malformed VPN address pool range", "ip local pool", record.name)
            self.config.vpn_address_pools.append(self._with_source_context(record, index + 1))
        elif lower.startswith("tunnel-group "):
            children = handled_block(index)
            parts = line.split()
            name = parts[1] if len(parts) > 1 else "unknown"
            source_context = self._line_contexts.get(index + 1)
            record = next((item for item in self.config.tunnel_groups if item.name == name and item.source_context == source_context), None)
            if record is None:
                record = CiscoTunnelGroup(name=name, raw_lines=[])
                self.config.tunnel_groups.append(self._with_source_context(record, index + 1))
            record.raw_lines.extend([sanitize_raw_text(line), *map(sanitize_raw_text, children)])
            record.source_attributes.setdefault("raw_commands", []).append(line)
            if len(parts) > 2 and parts[2].lower() == "type":
                record.group_type = parts[3] if len(parts) > 3 else None
                _mark_explicit(record, "group_type")
            section = " ".join(parts[2:]).lower() if len(parts) > 2 and parts[2].lower() in {"general-attributes", "ipsec-attributes", "webvpn-attributes"} else None
            for child_line_number, child in enumerate(children, index + 2):
                child_parts = child.split()
                if child.lower() in {"general-attributes", "ipsec-attributes", "webvpn-attributes"}:
                    section = child.lower()
                    continue
                attrs = (record.general_attributes if section == "general-attributes" else
                         record.ipsec_attributes if section == "ipsec-attributes" else record.webvpn_attributes)
                child_lower_parts = [part.lower() for part in child_parts]
                if section == "ipsec-attributes" and (
                    child_lower_parts[:2] == ["ikev1", "pre-shared-key"]
                    or child_lower_parts[:3] in (
                        ["ikev2", "local-authentication", "pre-shared-key"],
                        ["ikev2", "remote-authentication", "pre-shared-key"],
                    )
                ):
                    operand = 2 if child_lower_parts[0] == "ikev1" else 3
                    if len(child_parts) <= operand or (
                        child_parts[operand] in {"0", "7"} and len(child_parts) <= operand + 1
                    ):
                        attrs.setdefault("raw_subcommands", []).append(sanitize_raw_text(child))
                        continue
                    if operand == 2:
                        record.ikev1_psk_present = True
                        _mark_explicit(record, "ikev1_psk_present")
                    else:
                        side = "local" if child_lower_parts[1] == "local-authentication" else "remote"
                        method_field = f"ikev2_{side}_authentication"
                        presence_field = f"ikev2_{side}_psk_present"
                        setattr(record, method_field, "pre-shared-key")
                        setattr(record, presence_field, True)
                        _mark_explicit(record, method_field, presence_field)
                    attrs["has_pre_shared_key"] = True
                    attrs.setdefault("raw_subcommands", []).append(sanitize_raw_text(child))
                    _mark_explicit(record, "ipsec_attributes")
                elif section == "webvpn-attributes" and (portal := re.fullmatch(
                    r"(group-alias|group-url)\s+(.+)\s+(enable|disable)", child, re.I
                )):
                    kind, value, state = portal.groups()
                    if value.startswith('"') and value.endswith('"'):
                        value = value[1:-1]
                    field = "portal_aliases" if kind.lower() == "group-alias" else "portal_urls"
                    getattr(record, field).append(CiscoVPNPortalEntry(
                        value=sanitize_raw_text(value), enabled=state.lower() == "enable",
                        source_order=child_line_number,
                    ))
                    _mark_explicit(record, field)
                elif child_parts and child_parts[0].lower() == "default-group-policy" and len(child_parts) > 1:
                    record.default_group_policy = child_parts[1]
                    _mark_explicit(record, "default_group_policy")
                elif child_parts and child_parts[0].lower() == "address-pool":
                    self._append_unique(record.address_pools, child_parts[1:])
                    _mark_explicit(record, "address_pools")
                elif child_parts and child_parts[0].lower() == "authentication-server-group" and len(child_parts) > 1:
                    record.authentication_method = " ".join(child_parts[1:])
                    record.general_attributes["authentication_server_group"] = child_parts[1]
                    _mark_explicit(record, "general_attributes")
                elif child_parts and child_parts[0].lower() == "trust-point" and len(child_parts) > 1:
                    record.trustpoint = child_parts[1]
                    _mark_explicit(record, "trustpoint")
                elif (section == "ipsec-attributes" and len(child_parts) > 2 and
                      child_lower_parts[:2] in (["ikev2", "local-authentication"], ["ikev2", "remote-authentication"])
                      and child_lower_parts[2] in {"certificate", "eap"}):
                    field = f"ikev2_{child_lower_parts[1].split('-')[0]}_authentication"
                    setattr(record, field, sanitize_raw_text(" ".join(child_parts[2:])))
                    presence = f"ikev2_{child_lower_parts[1].split('-')[0]}_psk_present"
                    setattr(record, presence, False)
                    _mark_explicit(record, field, presence)
                elif child_parts and child_parts[0].lower() in {"authentication", "ikev1-authentication", "ikev2-authentication"}:
                    record.authentication_method = " ".join(child_parts[1:])
                    _mark_explicit(record, "authentication_method")
                    if section == "webvpn-attributes":
                        record.webvpn_attributes[child_parts[0].lower()] = " ".join(child_parts[1:])
                        _mark_explicit(record, "webvpn_attributes")
                elif child_parts:
                    attrs.setdefault("raw_subcommands", []).append(sanitize_raw_text(child))
                    _mark_explicit(record, "webvpn_attributes" if section == "webvpn-attributes" else "general_attributes" if section == "general-attributes" else "ipsec_attributes")
            if record.raw_lines:
                record.extraction_status = "PARTIAL"
        elif lower.startswith("group-policy "):
            children = handled_block(index)
            try:
                parts = shlex.split(line)
            except ValueError:
                parts = line.split()
            name = parts[1] if len(parts) > 1 else "unknown"
            source_context = self._line_contexts.get(index + 1)
            record = next((item for item in self.config.group_policies if item.name == name and item.source_context == source_context), None)
            if record is None:
                record = CiscoGroupPolicy(name=name, raw_lines=[], source_attributes={"raw_command": line, "subcommands": []})
                self.config.group_policies.append(self._with_source_context(record, index + 1))
            if len(parts) > 2 and parts[2].lower() in {"internal", "external"}:
                record.policy_type = parts[2].lower()
                _mark_explicit(record, "policy_type")
            if len(parts) > 4 and parts[3].lower() == "from":
                record.parent = parts[4]
                _mark_explicit(record, "parent")
            record.raw_lines.extend([sanitize_raw_text(line), *map(sanitize_raw_text, children)])
            record.source_attributes["subcommands"].extend(map(sanitize_raw_text, children))
            webvpn_indent = None
            for child_index, child in enumerate(children, index + 1):
                raw_child = lines[child_index]
                indent = len(raw_child) - len(raw_child.lstrip())
                if webvpn_indent is not None and indent <= webvpn_indent:
                    webvpn_indent = None
                child_parts = child.split()
                if child_parts and child_parts[0].lower() == "webvpn":
                    webvpn_indent = indent
                    record.webvpn_attributes.setdefault("raw_subcommands", []).append(sanitize_raw_text(child))
                    _mark_explicit(record, "webvpn_attributes")
                    continue
                if webvpn_indent is not None and child.lower() in {"anyconnect-essentials", "no anyconnect-essentials"}:
                    record.anyconnect_essentials = child.lower() == "anyconnect-essentials"
                    _mark_explicit(record, "anyconnect_essentials")
                    continue
                if len(child_parts) < 2:
                    record.raw_attributes.setdefault("unmodeled_lines", []).append(sanitize_raw_text(child))
                    continue
                key, values = child_parts[0].lower(), child_parts[1:]
                if key == "address-pools": self._append_unique(record.address_pools, values[1:] if values[0].lower() == "value" else values); _mark_explicit(record, "address_pools")
                elif key == "dns-server": self._append_unique(record.dns_servers, values[1:] if values[0].lower() == "value" else values); _mark_explicit(record, "dns_servers")
                elif key == "split-tunnel-policy": record.split_tunnel_policy = values[0]; _mark_explicit(record, "split_tunnel_policy")
                elif key == "split-tunnel-all-dns" and len(values) == 1 and values[0].lower() in {"enable", "disable", "inherit"}:
                    record.split_tunnel_all_dns = values[0].lower()
                    _mark_explicit(record, "split_tunnel_all_dns")
                elif webvpn_indent is not None and key == "customization" and len(values) == 2 and values[0].lower() == "value":
                    record.webvpn_customization = values[1]
                    _mark_explicit(record, "webvpn_customization")
                elif key == "split-tunnel-network-list":
                    record.split_tunnel_acl = values[-1]
                    _mark_explicit(record, "split_tunnel_acl")
                elif key == "vpn-tunnel-protocol": self._append_unique(record.vpn_protocols, values); _mark_explicit(record, "vpn_protocols")
                elif key == "vpn-idle-timeout": record.idle_timeout = " ".join(values); _mark_explicit(record, "idle_timeout")
                elif key == "vpn-session-timeout": record.session_timeout = " ".join(values); _mark_explicit(record, "session_timeout")
                elif key == "default-domain": record.default_domain = " ".join(values); _mark_explicit(record, "default_domain")
                elif key == "vpn-access-hours": record.vpn_access_hours = values[-1]; _mark_explicit(record, "vpn_access_hours")
                elif key == "vpn-filter":
                    if values and values[-1].lower() == "none":
                        record.vpn_filter_acl = None
                        record.vpn_filter_cleared = True
                        _mark_explicit(record, "vpn_filter_cleared")
                    else:
                        record.vpn_filter_acl = values[-1]
                        record.vpn_filter_cleared = False
                        _mark_explicit(record, "vpn_filter_acl")
                elif key == "vpn-simultaneous-logins" and values and values[-1].isdigit():
                    record.vpn_simultaneous_logins = int(values[-1])
                    _mark_explicit(record, "vpn_simultaneous_logins")
                elif key == "wins-server":
                    self._append_unique(record.wins_servers, values[1:] if values[0].lower() == "value" else values)
                    _mark_explicit(record, "wins_servers")
                elif key == "group-policy": record.parent = values[-1]; _mark_explicit(record, "parent")
                elif child_parts[0].lower() in {"group-alias", "group-url", "anyconnect", "url-entry", "customization", "activex", "activex-relay", "keep-installer", "port-forward", "tunnel-group-list"}:
                    record.webvpn_attributes.setdefault(child_parts[0].lower(), []).append(" ".join(values))
                elif webvpn_indent is not None:
                    record.webvpn_attributes.setdefault("raw_subcommands", []).append(sanitize_raw_text(child))
                    _mark_explicit(record, "webvpn_attributes")
                else:
                    record.raw_attributes.setdefault("unmodeled_lines", []).append(sanitize_raw_text(child))
                    record.extraction_status = "PARTIAL"
            record.extraction_status = "PARTIAL"
        elif lower.startswith("aaa-server "):
            children = handled_block(index)
            self._parse_aaa_server(line, children, index)
        elif lower.startswith(("aaa authentication ", "aaa authorization ", "aaa accounting ")):
            mark_handled(index, index + 1)
            self._parse_aaa_rule(line, index)
        elif lower.startswith("username "):
            parts = line.split()
            if len(parts) >= 3 and parts[2].lower() == "attributes":
                children = handled_block(index)
            else:
                mark_handled(index, index + 1)
                children = []
            self._parse_local_username(line, index, children or None)
        elif re.fullmatch(r"(?:no\s+)?crypto\s+ikev([12])\s+enable\s+(\S+)", line, re.I):
            mark_handled(index, index + 1)
            match = re.fullmatch(r"(?:no\s+)?crypto\s+ikev([12])\s+enable\s+(\S+)", line, re.I)
            version, interface = match.groups()
            self.config.crypto_settings.append(self._with_source_context(CiscoCryptoGlobalSetting(
                name=f"ikev{version}-enable:{interface}", setting_type="ike-enable",
                ike_version=f"ikev{version}", interface=interface, enabled=not lower.startswith("no "),
                raw_lines=[sanitize_raw_text(line)],
                raw_line=sanitize_raw_text(line), extraction_status="EXTRACTED", requires_manual_review=False,
            ), index + 1))
        elif re.fullmatch(r"crypto\s+ikev2\s+remote-access\s+trustpoint\s+(\S+)", line, re.I):
            mark_handled(index, index + 1)
            trustpoint = line.split()[-1]
            self.config.crypto_settings.append(self._with_source_context(CiscoCryptoGlobalSetting(
                name=f"ikev2-remote-access-trustpoint:{trustpoint}", setting_type="remote-access-trustpoint",
                ike_version="ikev2", value=trustpoint, raw_lines=[sanitize_raw_text(line)],
                raw_line=sanitize_raw_text(line), extraction_status="EXTRACTED", requires_manual_review=False,
            ), index + 1))
        elif re.fullmatch(r"crypto\s+isakmp\s+identity\s+(\S+)", line, re.I):
            mark_handled(index, index + 1)
            value = line.split()[-1]
            self.config.crypto_settings.append(self._with_source_context(CiscoCryptoGlobalSetting(
                name="isakmp-identity", setting_type="isakmp-identity", value=value,
                raw_lines=[sanitize_raw_text(line)], raw_line=sanitize_raw_text(line),
                extraction_status="EXTRACTED", requires_manual_review=False,
            ), index + 1))
        elif re.fullmatch(r"crypto\s+ipsec\s+security-association\s+pmtu-aging\s+(\S+)", line, re.I):
            mark_handled(index, index + 1)
            value = line.split()[-1]
            self.config.crypto_settings.append(self._with_source_context(CiscoCryptoGlobalSetting(
                name="ipsec-pmtu-aging", setting_type="ipsec-pmtu-aging", value=value,
                raw_lines=[sanitize_raw_text(line)], raw_line=sanitize_raw_text(line),
                extraction_status="EXTRACTED", requires_manual_review=False,
            ), index + 1))
        elif re.fullmatch(r"wccp\s+interface\s+\S+\s+\S+\s+redirect\s+(?:in|out)", line, re.I):
            mark_handled(index, index + 1)
            _, _, interface, service_id, _, direction = line.split()
            record = next((item for item in self.config.wccp_settings if item.service_id == service_id and item.source_context == self._line_contexts.get(index + 1)), None)
            if record is None:
                record = CiscoWCCPSetting(name=f"wccp:{service_id}", service_id=service_id,
                                          extraction_status="EXTRACTED", requires_manual_review=False)
                self.config.wccp_settings.append(self._with_source_context(record, index + 1))
            record.interface, record.direction = interface, direction.lower()
            record.raw_lines.append(sanitize_raw_text(line))
        elif re.match(r"^wccp\s+\S+\s+redirect-list\s+", lower):
            mark_handled(index, index + 1)
            parts = line.split()
            service_id = parts[1]
            record = next((item for item in self.config.wccp_settings if item.service_id == service_id and item.source_context == self._line_contexts.get(index + 1)), None)
            if record is None:
                record = CiscoWCCPSetting(name=f"wccp:{service_id}", service_id=service_id,
                                          extraction_status="EXTRACTED", requires_manual_review=False)
                self.config.wccp_settings.append(self._with_source_context(record, index + 1))
            for key, field in (("redirect-list", "redirect_acl"), ("group-list", "group_acl")):
                if key in [part.lower() for part in parts]:
                    position = [part.lower() for part in parts].index(key)
                    if position + 1 < len(parts):
                        setattr(record, field, parts[position + 1])
            record.password_present = "password" in [part.lower() for part in parts]
            record.raw_lines.append(sanitize_raw_text(line))
        elif re.fullmatch(r"dynamic-access-policy-record\s+\S+", line, re.I):
            children = handled_block(index)
            name = line.split()[1]
            record = CiscoDynamicAccessPolicy(
                name=name, raw_lines=[sanitize_raw_text(line), *[sanitize_raw_text(child) for child in children]],
                extraction_status="PARTIAL" if children else "EXTRACTED",
                requires_manual_review=bool(children),
            )
            if children:
                record.raw_extra["unmodeled_lines"] = [sanitize_raw_text(child) for child in children]
                record.review_reasons.append("Dynamic access policy child settings are source-preserved")
            self.config.dynamic_access_policies.append(self._with_source_context(record, index + 1))
        elif lower.startswith("class-map") and not raw[:1].isspace():
            handled_block(index)
            self.config.class_maps.append(self._with_source_context(self._parse_class_map_block(lines, index), index + 1))
        elif lower.startswith("policy-map") and not raw[:1].isspace():
            handled_block(index)
            self.config.policy_maps.append(self._with_source_context(self._parse_policy_map_block(lines, index), index + 1))
        elif lower.startswith("tcp-map") and not raw[:1].isspace():
            handled_block(index)
            self.config.tcp_maps.append(self._with_source_context(self._parse_tcp_map_block(lines, index), index + 1))
        elif lower.startswith("service-policy") and not raw[:1].isspace():
            mark_handled(index, index + 1)
            self.config.service_policies.append(self._with_source_context(self._parse_service_policy_line(line, index + 1), index + 1))
    return handled_line_numbers
