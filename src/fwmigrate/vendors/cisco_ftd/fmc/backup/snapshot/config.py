"""Project explicit VMS snapshot configuration without joining deployment UUIDs."""
from collections import Counter, defaultdict
from ipaddress import ip_address, ip_interface, ip_network
import re

from ....model import (
    CiscoFTDManualNATRule, CiscoFTDNATPolicy, CiscoFTDNativeResource, CiscoFTDReference, CiscoFTDRoute,
    CiscoFTDSecurityIntelligencePolicy,
)
from ..policy_evidence import native_token
from ..provenance import backup_source_provenance
from .adapter import _id, _text
from .platform import is_platform_setting, platform_setting
from ..selector_literals import decode_selector_literal, selector_literal_shapes

_PLANE = "fmc-backup-vms"
_NAT_BINDINGS = {
    "src-orig-network-bB": "Network", "src-trans-network-bB": "Network",
    "dest-orig-network-bB": "Network", "dest-trans-network-bB": "Network",
    "orig-srv-bB": "Service", "trans-srv-bB": "Service",
    "orig-intf-role": "SecurityZone", "trans-intf-role": "SecurityZone",
}
_ACP_SELECTORS = {
    "condition/sources": "Network", "condition/destinations": "Network",
    "condition/source-ports": "PortObject", "condition/destination-ports": "PortObject",
    "condition/urls": "URLObject", "condition/url-list-and-feeds": "SecurityIntelligence",
    "from-zones": "SecurityZone", "to-zones": "SecurityZone",
    "actions/variable-set": "VariableSet", "actions/snort3-ips-policy": "IDReferrerObject",
}
_POLICY_BINDINGS = {
    "IdentityPolicySettings": {"identity-policy": "NGFWIdentityPolicy"},
    "PrefilterPolicySettings": {"prefilter-policy": "IDReferrerObject"},
    "NetAnalysisAndIntrusionPolicy": {
        "intrusion-policy": "IntrusionPolicy", "default-nAP": "IntrusionPolicy",
        "snort3-default-nAP": "IDReferrerObject", "intrusion-policy-var-set": "VariableSet",
        "snort3-ips-policy": "IDReferrerObject",
    },
}
_INTERFACE_MAP = {
    "PixF1InterfaceEnabled": "bool", "PixF1InterfaceManagementOnly": "bool",
    "PixF1InterfaceIPv6EnableIPv6": "bool", "PixF1InterfaceIPv6EnableAutoConfig": "bool",
    "PixF1InterfaceIPv6EnableRa": "bool", "PixF1InterfaceIPv6EnforceEui64": "bool",
    "PixF1InterfaceIfName": "name", "PixF1InterfaceIpAddr": "ip", "PixF1InterfaceNetmask": "mask",
    "PixF1InterfaceVLAN": "vlan", "PixF1MTU": "mtu", "PixF1InterfaceSecurityZoneId": "zone",
}


def _interface_map(node, objects):
    entries = node.findall("map")
    counts = Counter(entry.findtext("key") for entry in entries)
    fields = {}
    for entry in entries[:256]:
        key, value = entry.findtext("key"), entry.findtext("value")
        shape = _INTERFACE_MAP.get(key)
        if not shape or counts[key] != 1 or not value:
            continue
        if shape == "bool" and value in {"true", "false"}:
            fields[key] = value == "true"
        elif shape == "name" and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", value):
            fields[key] = value
        elif shape == "ip":
            try:
                fields[key] = str(ip_address(value))
            except ValueError:
                pass
        elif shape == "mask":
            if re.fullmatch(r"[0-9]{1,2}", value) and int(value) <= 32:
                fields[key] = int(value)
            elif re.fullmatch(r"[0-9.]{7,15}", value):
                try:
                    ip_network(f"0.0.0.0/{value}")
                    fields[key] = value
                except ValueError:
                    pass
        elif shape in {"vlan", "mtu"} and re.fullmatch(r"[0-9]{1,5}", value):
            maximum = 4094 if shape == "vlan" else 65535
            if 1 <= int(value) <= maximum:
                fields[key] = int(value)
        elif shape == "zone" and _id(value):
            fields[key] = _binding(value, "SecurityZone", objects)
    return fields


def _signed_id(value):
    return value if isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,24}", value) else None


def _snapshot_access_rule(config, node, base, objects, literal_shapes):
    """Retain native selector evidence without inferring action or deployment."""
    bindings = {}
    for path, expected in _ACP_SELECTORS.items():
        nodes = node.findall(path)
        if not nodes:
            continue
        entries = []
        for child in nodes[:256]:
            value = _signed_id(child.text) if not len(child) else None
            if value is None:
                entries.append((decode_selector_literal(path, child.text, literal_shapes) if not len(child) else None)
                               or {"status": "UNVERIFIED_FORMAT"})
            elif value.startswith("-"):
                entries.append({"native_code": value, "status": "UNVERIFIED_CODE"})
            else:
                entries.append(_binding(value, expected, objects))
        bindings[path] = {"entries": entries, "observed_count": len(nodes),
                          "truncated": len(nodes) > 256}
    # Preserve the observed compact selector shape without interpreting its codes.
    apps = node.findall("condition/applications")
    if apps:
        entries = []
        for app in apps[:256]:
            match = re.fullmatch(r"([A-Za-z])\|([0-9]{1,24})", app.text or "")
            entries.append({"native_type_code": match[1], "native_id": match[2], "status": "UNVERIFIED_CODE"}
                           if match else {"status": "UNVERIFIED_FORMAT"})
        bindings["condition/applications"] = {"entries": entries, "observed_count": len(apps),
                                             "truncated": len(apps) > 256}
    enabled = {"true": True, "false": False}.get((node.get("enabled") or "").lower())
    details = {"enabled": enabled, "native_bindings": bindings, "effective_order_verified": False}
    condition = node.find("condition")
    if condition is not None:
        if (action := _signed_id(condition.get("rule-action"))) is not None:
            details["native_action_code"] = action
        if (match := {"true": True, "false": False}.get(condition.get("match"))) is not None:
            details["native_condition_match"] = match
    extension = node.find("extension")
    if extension is not None:
        logging = {}
        for key in ("send-events-to-dC", "log-files", "log-begin", "log-end", "syslog-enabled"):
            if (value := {"true": True, "false": False}.get(extension.get(key))) is not None:
                logging[key] = value
        for key in ("syslog-config", "snmp-config"):
            if (value := _signed_id(extension.get(key))) is not None:
                logging[key] = value
        if logging:
            details["native_logging"] = logging
    for key in ("bidirectional", "generatemirrorrule"):
        if (value := {"true": True, "false": False}.get(node.get(key))) is not None:
            details[key] = value
    for key, value in (("order_id", node.get("order-id")),
                       ("ips_profile", node.findtext("actions/ips-profile"))):
        if (identifier := _signed_id(value)) is not None:
            details[key] = identifier
    details["action_semantics_verified"] = False
    config.native_resources.append(CiscoFTDNativeResource(**base, raw_extra=details))


def _number(value):
    return int(value) if _id(value) else None


def _nat_native_literals(node):
    """Retain explicit native values without interpreting interface or NAT semantics."""
    fields = {}
    for key in ("orig-intf", "trans-intf"):
        value = node.findtext(key)
        if value is not None:
            fields[key] = ({"status": "EMPTY"} if not value.strip() else
                           {"status": "NATIVE_LITERAL", "value": "any"} if value.strip().lower() == "any" else
                           {"status": "UNVERIFIED_FORMAT"})
    key = "src-trans-iPAddr"
    if (value := node.findtext(key)) is not None:
        if not value.strip():
            fields[key] = {"status": "EMPTY"}
        elif len(value.strip()) > 45 or "%" in value:
            fields[key] = {"status": "UNVERIFIED_FORMAT"}
        else:
            try:
                address = str(ip_address(value.strip()))
            except ValueError:
                fields[key] = {"status": "UNVERIFIED_FORMAT"}
            else:
                fields[key] = {"status": "NATIVE_LITERAL", "value": address}
    return fields


def _nat_operand_states(node, bindings):
    states = {}
    for field in _NAT_BINDINGS:
        child = node.find(field)
        value = child.text if child is not None else None
        states[field] = ("ABSENT" if child is None else "EMPTY" if not value else
                         "UNVERIFIED_CODE" if (code := _signed_id(value)) and code.startswith("-") else
                         bindings[field]["status"] if field in bindings else "UNVERIFIED_FORMAT")
    return states


def _literal_networks(data):
    rows = []
    for node in data.findall("networks")[:256]:
        address, mask = node.findtext("address"), node.findtext("mask")
        try:
            ip = ip_address(address)
            if mask:
                ip_network(f"{ip}/{mask}", strict=False)
            rows.append({"address": str(ip), "mask": mask if mask and re.fullmatch(r"[0-9.]{1,45}", mask) else None})
        except (ValueError, TypeError):
            continue
    return rows


def _service_elements(data):
    rows = []
    for node in data.findall("service-elements")[:256]:
        row = {}
        for key in ("protocol", "db-src-port-range", "db-dst-port-range", "icmp-msg", "icmp-code"):
            value = node.findtext(key)
            if value and re.fullmatch(r"[A-Za-z0-9_ ,:/-]{1,80}", value):
                row[key] = value
        if row:
            rows.append(row)
    return rows


def _binding(value, expected, objects):
    if not _id(value):
        return None
    matches = objects.get((value, expected), ())
    row = {"snapshot_id": value, "type": expected,
           "status": "RESOLVED" if len(matches) == 1 else "AMBIGUOUS" if matches else "UNRESOLVED"}
    if len(matches) == 1:
        obj = matches[0]
        row["name"] = _text(obj.findtext("name") or obj.findtext("node-name"))
        if expected in {"Network", "PortObject", "Service", "PortList", "SecurityZone", "URLObject",
                        "NGFWIdentityPolicy", "IntrusionPolicy", "VariableSet", "IDReferrerObject"}:
            row["inventory_id"] = f"vms-object:{expected}:{value}"
            row["native_group"] = {"true": True, "false": False}.get(obj.get("group"))
        data = obj.find("data")
        if data is not None:
            if expected == "Network":
                row["networks"] = _literal_networks(data)
            elif expected == "Service":
                row["service_elements"] = _service_elements(data)
            elif expected == "InterfaceRole":
                row["patterns"] = [n.text for n in data.findall("patterns")[:64]
                                   if n.text and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", n.text)]
    return row


def _reference(binding):
    if not binding:
        return None
    return CiscoFTDReference(name=binding.get("name"), source_type="vms-" + binding["type"],
                             value=binding)


def _route_network_ids(value):
    if not isinstance(value, str) or len(value) > 16384:
        return None
    if not re.fullmatch(r"\[\s*[0-9]{1,24}(?:\s*,\s*[0-9]{1,24})*\s*\]", value):
        return None
    ids = re.findall(r"[0-9]{1,24}", value)
    return ids if len(ids) <= 256 else None


def _add_routes(config, node, base, objects):
    entries = defaultdict(list)
    for pair in node.findall("map")[:128]:
        key = pair.findtext("key")
        if key in {"PixStaticRouteTrack", "PixStaticRouteMetric", "PixStaticRouteGateway",
                   "PixStaticRouteNetwork", "PixStaticRouteTunnel", "PixStaticRouteInterface"}:
            entries[key].append(pair.findtext("value"))
    # Duplicate keys cannot establish one route.
    if any(len(values) != 1 for values in entries.values()):
        return 0
    values = {key: items[0] for key, items in entries.items()}
    ids = _route_network_ids(values.get("PixStaticRouteNetwork"))
    if ids is None:
        return 0
    gateway = _binding(values.get("PixStaticRouteGateway"), "Network", objects)
    interface = _binding(values.get("PixStaticRouteInterface"), "InterfaceRole", objects)
    gateway_value = None
    if gateway and gateway["status"] == "RESOLVED":
        networks = gateway.get("networks", [])
        if len(networks) == 1:
            try:
                address = ip_interface(f"{networks[0]['address']}/{networks[0]['mask']}"
                                       if networks[0]["mask"] else networks[0]["address"])
                if address.network.prefixlen == address.max_prefixlen:
                    gateway_value = str(address.ip)
            except ValueError:
                pass
    metric = _number(values.get("PixStaticRouteMetric"))
    tunnel = {"true": True, "false": False}.get(str(values.get("PixStaticRouteTunnel")).lower())
    track = _number(values.get("PixStaticRouteTrack"))
    count = 0
    for position, uid in enumerate(ids, 1):
        binding = _binding(uid, "Network", objects)
        networks = binding.get("networks", []) if binding else []
        for literal_index, network in enumerate(networks or [None], 1):
            value = None
            family = None
            if network and network["mask"]:
                address = ip_address(network["address"])
                value = f"{address}/{network['mask']}"
                family = f"IPv{address.version}"
            destination = CiscoFTDReference(name=binding.get("name") if binding and value else None,
                value=value, source_type="vms-Network")
            attrs = {**base["source_attributes"], "snapshot_route_id": base["source_id"],
                     "network_position": position, "literal_position": literal_index,
                     "native_route_bindings": {"destination": binding, "gateway": gateway, "interface": interface},
                     "native_track_id": track}
            attrs.update(backup_source_provenance(
                config,
                source_plane=_PLANE,
                source_path="vms-policy-data/vms-policy/PixStaticRouteTable/routes",
                resource_kind="VMSStaticRoute",
                archive_member="snapshot.xml",
                record_position=position,
                occurrence=literal_index if literal_index > 1 else None,
                parent_keys=(base["source_id"],) if base.get("source_id") else (),
                source_context=base.get("source_context"),
            ))
            config.routes.append(CiscoFTDRoute(
                **{**base, "source_id": f"vms-route:{base['source_id']}:{position}:{literal_index}",
                   "source_attributes": attrs},
                destination=destination, address_family=family, metric=metric, tunneled=tunnel,
                interface=_reference(interface) if interface and interface.get("name") else None,
                gateway=CiscoFTDReference(value=gateway_value, source_type="literal") if gateway_value else None))
            count += 1
    return count


def add_snapshot_configuration(config, root):
    """Keep VMS policy groups separate from selected deployment and LINA data."""
    meta = config.source_metadata
    context = f"archive:{meta['archive_id']}/revision:{meta['revision']}/vms"
    counts = Counter()
    positions = Counter()

    def record_base(node, kind, *, source_path, parent_keys=(), attributes=None):
        key = (source_path, kind)
        positions[key] += 1
        source_attributes = {"native_type": kind, "deployment_verified": False, **(attributes or {})}
        source_attributes.update(backup_source_provenance(
            config,
            source_plane=_PLANE,
            source_path=source_path,
            resource_kind=kind,
            archive_member="snapshot.xml",
            record_position=positions[key],
            parent_keys=parent_keys,
            source_context=context,
        ))
        return dict(name=_text(node.findtext("name")), source_id=_id(node.get("id")),
                    source_plane=_PLANE, source_context=context, source_attributes=source_attributes)

    objects = defaultdict(list)
    for obj in root.iter("vms-object"):
        if _id(obj.get("id")):
            objects[obj.get("id"), obj.findtext("type")].append(obj)
    literal_shapes = selector_literal_shapes(objects)

    assignments = defaultdict(list)
    for src in root.findall("vms-policy-assignments/vms-assignment-src"):
        for target in src.findall("vms-assignment-target"):
            if _id(src.get("id")) and _id(target.get("id")):
                assignments[src.get("id"), src.get("type")].append(
                    {"id": target.get("id"), "type": (target.get("type") if target.get("type") in {
                         "TARGET.NGFW.L3", "VPNH.SUBTOPO.POINT_TO_POINT",
                         "RA.VPNH.SUBTOPO.REMOTE_ACCESS"} else None)})
    group_info = defaultdict(list)
    for group in root.findall("vms-policy-hierarchy/vms-policy-group"):
        key = group.get("id"), group.get("type")
        info = {"group_id": _id(key[0]), "targets": assignments.get(key, [])}
        if key[1] == "PG.FIREWALL.NGFWAccessControlPolicy":
            info["group_name"] = _text(group.get("name"))
            info["group_type"] = key[1]
        for node in group.findall("vms-policy-container/vms-policies/vms-policy"):
            group_info[id(node)].append(info)

    rules = []
    for node in root.iter("vms-policy"):
        kind, uid = node.findtext("type"), _id(node.get("id"))
        if uid and kind in {*_POLICY_BINDINGS, "PrefilterRule", "PrefilterPolicyDefaultAction"}:
            if counts[kind] >= 4096:
                counts[kind + "_truncated"] += 1
                continue
            groups = group_info.get(id(node), [])
            base = record_base(
                node, kind,
                source_path="vms-policy-data/vms-policy",
                parent_keys=tuple(str(group["group_id"]) for group in groups if group.get("group_id")),
                attributes={"resource_type": "VMSPolicySettings",
                            "policy_groups": groups if len(groups) == 1 else []},
            )
            base["name"] = _text(node.findtext("rule-name") or node.findtext("name"))
            if kind in _POLICY_BINDINGS:
                links = {field: _binding(value, expected, objects)
                         for field, expected in _POLICY_BINDINGS[kind].items()
                         if (value := node.get(field)) and _id(value)}
                config.native_resources.append(CiscoFTDNativeResource(
                    **base, raw_extra={"native_bindings": links, "effective_assignment_verified": False}))
            else:
                _snapshot_access_rule(config, node, base, objects, literal_shapes)
            counts[kind] += 1
            continue
        if is_platform_setting(kind) and uid:
            if counts[kind] >= 4096:
                counts[kind + "_truncated"] += 1
                continue
            groups = group_info.get(id(node), [])
            base = record_base(
                node, kind,
                source_path="vms-policy-data/vms-policy",
                parent_keys=tuple(str(group["group_id"]) for group in groups if group.get("group_id")),
                attributes={"policy_groups": groups if len(groups) == 1 else []},
            )
            config.native_resources.append(platform_setting(node, base, objects, _binding))
            counts[kind] += 1
            continue
        if kind not in {"ManualNat64Rule", "SecurityIntelligencePolicy", "PixF1InterfaceTable",
                        "PixStaticRouteTable", "UnifiedNGFWRule", "UnifiedNGFWDefaultAction"} or not uid:
            continue
        if counts[kind] >= 4096:
            counts[kind + "_truncated"] += 1
            continue
        groups = group_info.get(id(node), [])
        base = record_base(
            node, kind,
            source_path="vms-policy-data/vms-policy",
            parent_keys=tuple(str(group["group_id"]) for group in groups if group.get("group_id")),
            attributes={"policy_groups": groups if len(groups) == 1 else []},
        )
        if kind in {"UnifiedNGFWRule", "UnifiedNGFWDefaultAction"}:
            base["source_attributes"]["resource_type"] = "VMSAccessControlRule"
            base["name"] = _text(node.findtext("rule-name") or node.findtext("name"))
            _snapshot_access_rule(config, node, base, objects, literal_shapes)
        elif kind == "ManualNat64Rule":
            bindings = {}
            for field, expected in _NAT_BINDINGS.items():
                if binding := _binding(node.findtext(field), expected, objects):
                    bindings[field] = binding
            native = {"bindings": bindings, "native_literals": _nat_native_literals(node),
                      "operand_states": _nat_operand_states(node, bindings),
                      "effective_order_verified": False, "translation_semantics_verified": False}
            for key in ("flags", "pat-pool-bB", "intf-iPin-destination"):
                if (value := _number(node.findtext(key))) is not None:
                    native[key] = value
            rules.append(CiscoFTDManualNATRule(
                **base, observed_collection_order=len(rules) + 1,
                original_source=_reference(bindings.get("src-orig-network-bB")),
                translated_source=_reference(bindings.get("src-trans-network-bB")),
                original_destination=_reference(bindings.get("dest-orig-network-bB")),
                translated_destination=_reference(bindings.get("dest-trans-network-bB")),
                raw_extra=native))
        elif kind == "SecurityIntelligencePolicy":
            entries = []
            nodes = node.findall("si-rules")
            for position, entry in enumerate(nodes[:4096], 1):
                row = {"position": position}
                for key in ("si-url-id", "si-url-list-feed-id", "zone-id", "si-list-feed-id",
                            "si-nw-id", "policy-id", "index", "version"):
                    value = entry.findtext(key)
                    if isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,24}", value):
                        row[key] = value
                if action := native_token(entry.findtext("action")):
                    row["action"] = action
                entries.append(row)
            config.security_intelligence_policies.append(CiscoFTDSecurityIntelligencePolicy(
                **base, raw_extra={"native_si_rules": entries, "observed_count": len(nodes),
                                   "truncated": len(nodes) > 4096}))
        elif kind == "PixStaticRouteTable":
            counts["projected_route_rows"] += _add_routes(config, node, base, objects)
        else:
            details = {}
            if mapped := _interface_map(node, objects):
                details["native_interface_fields"] = mapped
            for key in ("hardware-name", "intf-hardware-name", "interface-name", "interface-type", "interface-mode"):
                value = node.findtext(key)
                if value and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", value):
                    details[key] = value
            for key in ("vlan-id", "sub-intf-id", "security-zone-id", "security-level"):
                if (value := _number(node.findtext(key))) is not None:
                    details[key] = value
            address, mask = node.findtext("ip-address"), node.findtext("net-mask")
            try:
                parsed = ip_interface(address)
                details["ip-address"] = str(parsed.ip)
                if "/" in address:
                    details["prefix_length"] = parsed.network.prefixlen
                if mask:
                    ip_network(f"{parsed.ip}/{mask}", strict=False)
                    details["net-mask"] = mask if re.fullmatch(r"[0-9.]{1,45}", mask) else None
            except (ValueError, TypeError):
                pass
            base["source_attributes"]["resource_type"] = "VMSInterface"
            config.native_resources.append(CiscoFTDNativeResource(**base, raw_extra=details))
        counts[kind] += 1
    if rules:
        config.nat_policies.append(CiscoFTDNATPolicy(
            name="Archived VMS NAT", source_plane=_PLANE, source_context=context,
            source_attributes={"synthetic_container": True, "deployment_verified": False},
            unclassified_manual_rules=rules))
        config.set_coverage_area("nat", {
            "status": "PARTIAL", "reason": "VMS NAT evidence; translation, order and deployment unverified"})
    meta["vms_configuration"] = dict(counts)
