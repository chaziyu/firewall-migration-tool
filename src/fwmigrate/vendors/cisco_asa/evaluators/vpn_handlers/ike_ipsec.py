"""Cisco ASA IKE, crypto-map, and certificate VPN handlers."""

from __future__ import annotations

from typing import List

from fwmigrate.vendors.cisco_asa.model.vpn import CiscoCryptoMap, CiscoIKEPolicy, CiscoTrustpointRecord
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from .. import _mark_explicit




def _parse_crypto_map_line(self, line: str, line_number: int, dynamic: bool = False) -> None:
    parts = line.split()
    offset = 2
    if len(parts) == offset + 3 and parts[offset + 1].lower() == "interface":
        name, interface = parts[offset], parts[offset + 2]
        context = self._line_contexts.get(line_number)
        record = next((item for item in self.config.crypto_maps
                       if item.name == name and item.sequence is None
                       and item.source_context == context), None)
        if record is None:
            record = CiscoCryptoMap(name=name, map_name=name, source_order=line_number,
                                    raw_lines=[], extraction_status="EXTRACTED",
                                    source_attributes={"raw_command": line})
            _mark_explicit(record, "map_name", "source_order")
            self.config.crypto_maps.append(self._with_source_context(record, line_number))
        record.interface_attachment = interface
        _mark_explicit(record, "interface_attachment")
        record.raw_lines.append(sanitize_raw_text(line))
        return
    if len(parts) <= offset + 1 or not parts[offset + 1].isdigit():
        self._record_diagnostic(line_number, line, "Malformed crypto map sequence", "crypto map", extraction_effect="PARSE_ERROR")
        return
    name, sequence = parts[offset], int(parts[offset + 1])
    source_context = self._line_contexts.get(line_number)
    key = (name, sequence, dynamic, source_context)
    record = next((item for item in self.config.crypto_maps if (item.name, item.sequence, item.is_dynamic, item.source_context) == key), None)
    if record is None:
        record = CiscoCryptoMap(name=name, map_name=name, sequence=sequence, is_dynamic=dynamic,
                                map_type="dynamic" if dynamic else "static", source_order=line_number,
                                raw_lines=[], extraction_status="EXTRACTED",
                                source_attributes={"raw_command": sanitize_raw_text(line)})
        _mark_explicit(record, "map_name", "sequence", "is_dynamic", "map_type", "source_order")
        self.config.crypto_maps.append(self._with_source_context(record, line_number))
    safe_line = sanitize_raw_text(line)
    record.raw_lines.append(safe_line)
    tokens = parts[offset + 2:]
    lowered = [token.lower() for token in tokens]
    if len(tokens) >= 3 and lowered[:2] == ["match", "address"]:
        record.acl_name = tokens[2]
        _mark_explicit(record, "acl_name")
    elif lowered[:2] == ["set", "peer"] and len(tokens) >= 3:
        self._append_unique(record.peers, [tokens[2]])
        record.peer = tokens[2]
        _mark_explicit(record, "peers", "peer")
    elif lowered[:2] == ["set", "transform-set"]:
        self._append_unique(record.transform_sets, tokens[2:])
        _mark_explicit(record, "transform_sets")
    elif lowered[:3] == ["set", "ikev1", "transform-set"] and len(tokens) >= 4:
        self._append_unique(record.transform_sets, tokens[3:])
        _mark_explicit(record, "transform_sets")
    elif lowered[:2] == ["set", "ikev2"] and len(tokens) >= 4 and lowered[2] in {"ipsec-proposal", "ipsec-proposals"}:
        self._append_unique(record.ikev2_proposals, tokens[3:])
        _mark_explicit(record, "ikev2_proposals")
    elif lowered[:2] == ["set", "pfs"] and (len(tokens) == 2 or
            len(tokens) == 3 and (lowered[2] == "none" or lowered[2].startswith("group"))):
        record.pfs_enabled = len(tokens) == 2 or lowered[2] != "none"
        record.pfs_group = tokens[2] if len(tokens) == 3 and lowered[2] != "none" else None
        _mark_explicit(record, "pfs_enabled", "pfs_group")
    elif lowered == ["set", "nat-t-disable"]:
        record.nat_traversal_disabled = True
        _mark_explicit(record, "nat_traversal_disabled")
    elif lowered[:2] == ["set", "reverse-route"] and (len(tokens) == 2 or
            len(tokens) == 3 and lowered[2] == "dynamic"):
        record.reverse_route = True
        record.reverse_route_dynamic = len(tokens) == 3
        _mark_explicit(record, "reverse_route", "reverse_route_dynamic")
    elif lowered[:3] == ["set", "security-association", "lifetime"]:
        if len(tokens) >= 5 and lowered[3] in {"seconds", "kilobytes"} and tokens[4].isdigit():
            field_name = f"security_association_lifetime_{lowered[3]}"
            setattr(record, field_name, int(tokens[4]))
            _mark_explicit(record, field_name)
        else:
            record.raw_options.append(safe_line)
            record.extraction_status = "PARSE_ERROR"
            record.requires_manual_review = True
    elif lowered[:2] == ["set", "connection-type"] and len(tokens) >= 3:
        record.raw_options.append(safe_line)
    elif lowered[:1] == ["interface"] and len(tokens) >= 2:
        record.interface_attachment = tokens[1]
        _mark_explicit(record, "interface_attachment")
    else:
        lowered = [token.lower() for token in tokens]
        if "dynamic" in lowered and lowered.index("dynamic") + 1 < len(tokens):
            record.dynamic_map = tokens[lowered.index("dynamic") + 1]
            _mark_explicit(record, "dynamic_map")
        elif tokens:
            record.raw_options.append(safe_line)
            record.extraction_status = "PARTIAL"
            record.review_reasons.append("Unsupported crypto-map child syntax")


def _parse_ike_child(self, record: CiscoIKEPolicy, children: List[str], line_number: int) -> None:
    for child in children:
        parts = child.split()
        if len(parts) < 2:
            record.raw_options.append(sanitize_raw_text(child))
            continue
        key, values = parts[0].lower(), parts[1:]
        value = " ".join(values)
        target = {"authentication": "authentication", "encryption": "encryption", "hash": "hash_algorithm",
                  "integrity": "integrity", "prf": "prf"}.get(key)
        if target:
            setattr(record, target, value)
            _mark_explicit(record, target)
            list_target = {
                "encryption": record.encryption_algorithms,
                "hash": record.hash_algorithms,
                "integrity": record.integrity_algorithms,
                "prf": record.prf_algorithms,
            }.get(key)
            if list_target is not None:
                self._append_unique(list_target, values)
                _mark_explicit(record, {
                    "encryption": "encryption_algorithms",
                    "hash": "hash_algorithms",
                    "integrity": "integrity_algorithms",
                    "prf": "prf_algorithms",
                }[key])
        elif key == "group":
            record.dh_group = value
            self._append_unique(record.dh_groups, values)
            _mark_explicit(record, "dh_group", "dh_groups")
        elif key == "lifetime" and (
            (len(parts) == 2 and parts[1].isdigit())
            or (len(parts) == 3 and parts[1].lower() == "seconds" and parts[2].isdigit())
        ):
            record.lifetime_seconds = int(parts[-1])
            _mark_explicit(record, "lifetime_seconds")
        elif key == "lifetime":
            record.extraction_status = "PARSE_ERROR"
            record.requires_manual_review = True
            record.raw_options.append(sanitize_raw_text(child))
            self._record_diagnostic(line_number, child, "Malformed IKE lifetime", "crypto ike policy", record.name)
        else:
            record.extraction_status = "PARTIAL"
            record.requires_manual_review = True
            record.raw_options.append(sanitize_raw_text(child))
            record.review_reasons.append("Unsupported IKE policy child syntax")


def _parse_certificate_chain(self, lines, i, line, line_number, certificate):
    name = certificate.group(1)
    record = next((item for item in self.config.trustpoint_records
                   if item.name == name and item.source_context == self._line_contexts.get(line_number)), None)
    if record is None:
        record = CiscoTrustpointRecord(name=name, source_context=self._line_contexts.get(line_number),
                                       extraction_status="SOURCE_ONLY", requires_manual_review=True)
        record.review_reasons.append("Certificate chain has no preceding trustpoint definition")
        self.config.trustpoint_records.append(record)
    record.certificate_present = True
    record.certificate_references.append(sanitize_raw_text(line))
    record.raw_lines.append(sanitize_raw_text(line))
    i += 1
    while i < len(lines) and lines[i][:1].isspace() and lines[i].strip() and not lines[i].strip().startswith("!"):
        # Certificate bodies are intentionally not retained.
        i += 1
    return i
