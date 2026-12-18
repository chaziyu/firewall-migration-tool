"""Conservative typed mapping for one archived FMC deployment.

Only known shapes are projected. The archived device ID is not a device UUID.
Missing/unsupported selectors are never interpreted as any; the whole source
remains partial until the native format and same-revision coverage are verified.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from ipaddress import ip_address, ip_network
import re
from uuid import UUID

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from .metadata import DeploymentMetadata
from ...model import (
    CiscoFTDAccessControlPolicy, CiscoFTDAccessControlRule,
    CiscoFTDCollectionMetadata, CiscoFTDCollectionPart, CiscoFTDConfig,
    CiscoFTDDeviceInterface, CiscoFTDNetworkAddress, CiscoFTDNetworkGroup,
    CiscoFTDPortObjectGroup, CiscoFTDProtocolPortObject, CiscoFTDReference,
    CiscoFTDSecurityZone,
)

PLANE = "fmc-backup"
FORMAT = "cisco-fmc-backup-v1"


def _text(value):
    if isinstance(value, str) and len(value) <= 1024:
        return sanitize_raw_text(value)
    return None


def _uuid(value):
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except ValueError:
        return None


def _bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return {"true": True, "false": False, "1": True, "0": False}.get(value.casefold())
    return None


def _reference(value):
    uid = _uuid(value)
    return CiscoFTDReference(source_id=uid) if uid else None


def _refs(values):
    if not isinstance(values, list):
        return None
    result = [_reference(value) for value in values]
    return result if all(item is not None for item in result) else None


def _identity(row_id, data):
    # Text UUIDs are explicit. Binary UUIDs are not decoded without a
    # confirmed crosswalk; payload UUID may independently establish identity.
    payload_id, text_id = _uuid(data.get("uuid")), _uuid(row_id)
    if payload_id and text_id and payload_id != text_id:
        return None
    return payload_id or text_id


def _base(row_id, data, table, context):
    payload_id, text_id = _uuid(data.get("uuid")), _uuid(row_id)
    if payload_id and text_id and payload_id != text_id:
        return None
    identity = _identity(row_id, data)
    name = _text(data.get("name"))
    if identity is None and name is None:
        return None
    return dict(name=name, source_id=identity, source_plane=PLANE,
                source_context=context,
                source_attributes={"backup_table": table, "source_name_explicit": name is not None})


def _literal(value, *, fqdn=False):
    if not isinstance(value, str) or len(value) > 253:
        return None
    try:
        return str(ip_address(value)), "Host"
    except ValueError:
        try:
            ip_network(value, strict=True)
            return value, "Network"
        except ValueError:
            pass
    if "-" in value:
        try:
            first, last = (ip_address(part.strip()) for part in value.split("-", 1))
            if first.version == last.version and int(first) <= int(last):
                return f"{first}-{last}", "Range"
        except ValueError:
            pass
    # The native field carries FQDNs as text in the ip list. Require the
    # accompanying FQDN marker and a syntactically valid, dotted DNS name.
    if fqdn and len(value) <= 253 and re.fullmatch(
        r"(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
        r"[A-Za-z][A-Za-z0-9-]{0,62}\.?", value
    ):
        return value, "FQDN"
    return None


def _project_object(config, kind, base, data):
    is_group = _bool(data.get("isGroup"))
    if kind in {"NetworkObject", "ServiceObject"}:
        if is_group is None:
            return False
        if is_group:
            members = _refs(data.get("refUuids"))
            if members is None:
                return False
            if kind == "NetworkObject":
                ips = data.get("ip")
                if ips not in (None, []):
                    # Group literal semantics are not yet established.
                    return False
                config.network_groups.append(CiscoFTDNetworkGroup(
                    **base, members=members, explicit_fields=["members"]))
            else:
                config.port_object_groups.append(CiscoFTDPortObjectGroup(
                    **base, members=members, explicit_fields=["members"]))
            return True
        if data.get("refUuids") not in (None, []):
            return False
        if kind == "NetworkObject":
            ips = data.get("ip")
            # A numeric FQDN identifier is not itself a hostname. Retain an
            # explicit IP literal as partial evidence even when this metadata
            # is present, without asserting FQDN semantics.
            if not isinstance(ips, list) or len(ips) != 1:
                return False
            literal = _literal(ips[0], fqdn=data.get("fqdnId") is not None)
            if literal is None:
                return False
            config.network_addresses.append(CiscoFTDNetworkAddress(
                **{**base, "source_attributes": {**base["source_attributes"],
                                               "native_type": _text(data.get("type")),
                                               "fqdn_reference_unverified": data.get("fqdnId") is not None}},
                value=literal[0], address_type=literal[1], explicit_fields=["value"]))
            return True
        protocol, port, code = (_text(data.get(key)) for key in ("protocol", "port", "code"))
        if protocol is None:
            return False
        config.protocol_port_objects.append(CiscoFTDProtocolPortObject(
            **base, protocol=protocol, port=port, icmp_code=code,
            explicit_fields=[key for key, value in (("protocol", protocol), ("port", port),
                                                    ("icmp_code", code)) if value is not None]))
        return True
    if kind == "SecurityZone":
        # The interfaceGroup discriminator is undocumented in this format.
        # A name alone cannot establish zone vs interface group.
        if _bool(data.get("interfaceGroup")) is not False:
            return False
        groups = data.get("interfaces")
        refs = None
        if isinstance(groups, list) and all(isinstance(group, dict) for group in groups):
            flattened = []
            for group in groups:
                items = group.get("interfaces")
                if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                    break
                flattened.extend(items)
            else:
                refs = _refs([item.get("interface_uuid") for item in flattened])
        if refs is None:
            return False
        config.security_zones.append(CiscoFTDSecurityZone(
            **base, interfaces=refs, explicit_fields=["interfaces"]))
        return True
    if kind == "NGFWInterface":
        zone = _reference(data.get("securityZoneUuid"))
        interface_type = _text(data.get("interfaceType"))
        device_id = _uuid(data.get("deviceUuid"))
        config.device_interfaces.append(CiscoFTDDeviceInterface(
            **{**base, "source_attributes": {**base["source_attributes"],
                "physical_interface": _text(data.get("physicalInterface")),
                "vlan_tag": data.get("vlanTag") if isinstance(data.get("vlanTag"), int) else None}},
            device_id=device_id, zone=zone, interface_type=interface_type,
            explicit_fields=[key for key, value in (("zone", zone), ("interface_type", interface_type))
                             if value is not None]))
        return True
    return False


def _selector(data, key):
    value = data.get(key)
    if isinstance(value, list):
        refs = _refs(value)
        return refs or None
    if not isinstance(value, dict):
        return None
    # Literal/geo formats are unverified, so avoid presenting partial matches
    # as a complete selector. Empty lists are not assumed to be ANY.
    if any(item not in (None, []) for field, item in value.items() if field != "objects"):
        return None
    refs = _refs(value.get("objects"))
    return refs or None


def _rejection(kind, data):
    if kind in {"NetworkObject", "ServiceObject"}:
        group = _bool(data.get("isGroup"))
        if group is None:
            return "unknown_group_flag"
        if group and _refs(data.get("refUuids")) is None:
            return "invalid_group_references"
        if group:
            return "unsupported_group_literals"
        if data.get("refUuids") not in (None, []):
            return "unexpected_references"
        return "unsupported_literal" if kind == "NetworkObject" else "missing_protocol"
    if kind == "SecurityZone":
        return "unsupported_zone_shape"
    return "unsupported_shape"


def _rule(base, data, policy, section, order):
    fields = {}
    disabled = _bool(data.get("disabled"))
    if disabled is not None:
        fields["enabled"] = not disabled
    action = _text(data.get("action"))
    if action is not None:
        fields["action"] = action
    for target, source in (
        ("source_zones", "sourceZones"), ("destination_zones", "destZones"),
        ("source_networks", "sourceNetworks"), ("destination_networks", "destNetworks"),
        ("source_ports", "sourcePorts"), ("destination_ports", "services"),
    ):
        value = _selector(data, source)
        if value is not None:
            fields[target] = value
    logging = data.get("logging")
    if isinstance(logging, dict):
        for target, key in (("log_begin", "beginning"), ("log_end", "end")):
            value = _bool(logging.get(key))
            if value is not None:
                fields[target] = value
    # Preserve the presence of unsupported conditions, not arbitrary values
    # that may contain secrets or unverified semantics.
    supported = {"uuid", "name", "id", "action", "disabled", "logging"}
    unmapped = sorted(key for key in (
        "sourceNetworks", "destNetworks", "sourceZones", "destZones",
        "sourcePorts", "services", "apps", "urls", "timeRange", "users",
        "sourceDynamicObjects", "destDynamicObjects", "ise", "destIse",
        "vlanTags", "ipsPolicy", "snort3IpsPolicy", "filePolicy", "varset",
        "sourceTunnelTags", "orig_client_networks", "comments"
    ) if key not in supported and data.get(key) not in (None, [], {}))
    return CiscoFTDAccessControlRule(
        **base, policy_id=policy.source_id, policy_name=policy.name,
        section=section, position=order, collection_order=order,
        explicit_fields=list(fields),
        raw_extra={"backup_unverified_condition_fields": unmapped,
                   "backup_selector_semantics_verified": False},
        **fields)


def _project_policies(config, policies, rules, counts):
    used = set()
    for base, data in policies:
        policy = CiscoFTDAccessControlPolicy(**base)
        sections = data.get("ruleSets")
        if isinstance(sections, list):
            policy.rules = []
            position = 0
            seen_rule_ids = set()
            for section in sections:
                if not isinstance(section, dict) or not isinstance(section.get("rules"), list):
                    counts["unrecognized_policy_section"] += 1
                    continue
                for ref in section["rules"]:
                    position += 1
                    uid = _uuid(ref)
                    matches = rules.get(uid, ()) if uid else ()
                    if len(matches) != 1:
                        counts["unresolved_ordered_rule"] += 1
                        continue
                    if uid in seen_rule_ids:
                        counts["duplicate_ordered_rule_reference"] += 1
                    seen_rule_ids.add(uid)
                    rbase, rdata = matches[0]
                    policy.rules.append(_rule(rbase, rdata, policy, _text(section.get("name")), position))
                    used.add(uid)
        else:
            counts["unrecognized_policy_order"] += 1
        if data.get("defaultRule") is not None:
            counts["unmapped_default_rule"] += 1
        config.access_control_policies.append(policy)
    counts["unassigned_rule_records"] += sum(len(items) for uid, items in rules.items() if uid not in used)


def map_deployment(rows, archive_id: str, revision: str) -> CiscoFTDConfig:
    context = f"archive:{archive_id}/revision:{revision}"
    config = CiscoFTDConfig(input_source_type=FORMAT, source_plane=PLANE, source_metadata={
        "source": FORMAT, "archive_id": archive_id, "revision": revision,
        "configuration_state": "ARCHIVED_UNVERIFIED",
        "coverage": {area: {"status": "PARTIAL" if area in {"objects", "acp", "zones", "interfaces"} else "UNAVAILABLE",
                            "reason": "Archived snapshot; native field and deployment semantics not yet verified"}
                     for area in ("objects", "acp", "zones", "interfaces", "routing", "nat", "vpn", "management", "ha")}
    })
    counts = Counter()
    policies = []
    rules = defaultdict(list)
    metadata = DeploymentMetadata()
    for table, row_id, kind, data in rows:
        if data is None or (base := _base(row_id, data, table, context)) is None:
            counts["invalid_or_unidentified_record"] += 1
            continue
        metadata.observe(kind, data, base["source_id"])
        if kind in {"NGFWPolicy", "NGFWHA", "Domain"}:
            continue
        if kind == "FirewallPolicy":
            policies.append((base, data))
        elif kind == "FirewallRule":
            uid = base["source_id"]
            if uid:
                rules[uid].append((base, data))
            else:
                counts["unidentified_rule"] += 1
        elif not _project_object(config, kind, base, data):
            counts[f"unmapped_{kind}"] += 1
            counts[f"rejected_{kind}_{_rejection(kind, data)}"] += 1
    _project_policies(config, policies, rules, counts)
    metadata_result = metadata.project()
    config.source_metadata["archived_device_evidence"] = metadata_result
    if metadata_result["ha_records"]:
        config.source_metadata["coverage"]["ha"] = {
            "status": "PARTIAL", "reason": "Archived HA records; membership and operational state unverified"
        }
    config.source_metadata["mapping_issues"] = {key: count for key, count in counts.items() if count}
    config.collection_metadata = CiscoFTDCollectionMetadata(
        status="PARTIAL", provided=True, parts=[
            CiscoFTDCollectionPart(name=name, status="PARTIAL", complete=False)
            for name in ("networkaddresses", "networkgroups", "protocolportobjects",
                         "portobjectgroups", "securityzones", "access_policies")
        ])
    config.unsupported_evidence = [{
        "source_path": "fmc-backup/source", "reason":
        "Experimental archived deployment subset; device identity, default actions, selectors, "
        "policy applicability, LINA and completeness are unverified. Not suitable for policy simulation or migration."
    }] + [{"source_path": "fmc-backup/mapping", "reason": f"{kind}: {count}"}
          for kind, count in counts.items() if count]
    return config
