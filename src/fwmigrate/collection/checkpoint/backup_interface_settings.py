"""Scoped candidate links from normalized CPM interface settings."""

from collections import Counter, defaultdict
import ipaddress
import re

from fwmigrate.collection.contracts import CollectionError

_RELATIONS = (
    ("jt_network_interface_anti_spoofing_settings_data", "networkinterface_objid",
     "antispoofingsettings_objid", "networkantispoofingsettings_data"),
    ("jt_network_interface_topology_settings_data", "networkinterface_objid",
     "topologysettings_objid", "networktopologysettings_data"),
    ("jt_gateway_network_anti_spoofing_settings_data", "gatewaynetwork_objid",
     "antispoofingsettings_objid", "networkantispoofingsettings_data"),
    ("jt_gateway_network_topology_settings_data", "gatewaynetwork_objid",
     "topologysettings_objid", "networktopologysettings_data"),
    ("jt_gateway_network_security_zone_settings_data", "gatewaynetwork_objid",
     "securityzonesettings_objid", "securityzonesettings_data"),
    ("jt_gateway_network_qos_settings_data", "gatewaynetwork_objid",
     "qossettings_objid", "networkqossettings_data"),
    ("jt_gateway_network_multicast_settings_data", "gatewaynetwork_objid",
     "multicastsettings_objid", "networkmulticastsettings_data"),
)
_FIELDS = {
    "networkantispoofingsettings_data": (
        "performantispoofing", "antispoofingaction", "antispoofingtrackingaction", "excludepackets", "excludednetwork",
    ),
    "networktopologysettings_data": ("topologycalculationtype",),
    "securityzonesettings_data": (
        "calculatedsecurityzone", "securitydefined", "securityzonename", "specificsecurityzone", "type",
    ),
    "networkqossettings_data": (
        "diffserv", "inboundactive", "inboundcustomrate", "inboundrate",
        "outboundactive", "outboundcustomrate", "outboundrate",
    ),
    "networkmulticastsettings_data": (
        "action", "enabled", "mcastaddrrestrict", "multicastaddress", "multicastaddresstype", "trackingaction",
    ),
}
_SCALAR = re.compile(r"[A-Za-z0-9_.:/ -]{1,128}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_MAX_TOPOLOGY_OCCURRENCES = 100_000


def _interface_fields(row):
    """Validate normalized interface attributes without interpreting type codes."""
    fields = {}
    for field in ("antispoof", "clusterinterface", "monitoredbycluster", "primaryvip", "vpntrusted",
                  "dualwan", "dynamicip", "enableoverlappingnat", "forcepolicy", "shared", "numbered",
                  "vpnvirtualtunnelitf"):
        if row.get(field) in ("t", "f"):
            fields[field] = row[field]
    for field in ("remoteaddress", "overlapnatdstipaddr", "overlapnatnetmask", "overlapnatsrcipaddr"):
        if _address(row.get(field)) is not None:
            fields[field] = row[field]
    for field in ("type", "vlantag"):
        value = row.get(field)
        if isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}", value):
            if field == "type" or int(value) <= 4094:
                fields[field] = value
    for field in ("vlanparentname", "parentinterfacename", "linkduplex", "linkspeed", "state"):
        value = row.get(field)
        if isinstance(value, str) and _SCALAR.fullmatch(value):
            fields[field] = value
    return fields


def _address(value):
    try:
        return ipaddress.ip_address(value) if isinstance(value, str) else None
    except ValueError:
        return None


def _unique_rows(rows, field="objid"):
    grouped = defaultdict(list)
    for row in rows:
        if row.get("domainid") and row.get(field):
            grouped[(row["domainid"], row[field])].append(row)
    return {key: values[0] for key, values in grouped.items() if len(values) == 1}


def _topology_branches(active, resolve_ref, counts):
    """Follow explicit CPM junctions without interpreting numeric topology codes."""
    bases = _unique_rows(active.get("topologysettings_data", ()))
    internals = _unique_rows(active.get("internaltopologysettings_data", ()))
    roots = _unique_rows(active.get("networktopologysettings_data", ()))
    internal_links = defaultdict(list)
    for row in active.get("jt_topology_settings_internal_topology_settings_data", ()):
        domain = row.get("domainid")
        internal_links[(domain, row.get("topologysettings_objid"))].append(
            row.get("internaltopologysettings_objid")
        )
    branches = defaultdict(list)
    occurrences = 0
    for branch in ("automatic", "manual"):
        table = f"jt_network_topology_settings_{branch}_topology_data"
        targets = defaultdict(list)
        for row in active.get(table, ()):
            targets[(row.get("domainid"), row.get("networktopologysettings_objid"))].append(
                row.get(f"{branch}topology_objid")
            )
        for (domain, root), values in targets.items():
            if (domain, root) not in roots or len(values) != 1:
                counts["ambiguous_or_missing_topology_branches"] += 1
                continue
            base_uid = values[0]
            base = bases.get((domain, base_uid))
            if base is None:
                counts["unresolved_topology_branches"] += 1
                continue
            occurrences += 1
            if occurrences > _MAX_TOPOLOGY_OCCURRENCES:
                raise CollectionError("Check Point topology references exceed the record limit.")
            item = {"branch": branch, "uid": base_uid}
            if isinstance(value := base.get("type"), str) and _SCALAR.fullmatch(value):
                item["type_code"] = value
            children = []
            child_ids = internal_links.get((domain, base_uid), ())
            duplicates = Counter(child_ids)
            for child_uid in child_ids:
                occurrences += 1
                if occurrences > _MAX_TOPOLOGY_OCCURRENCES:
                    raise CollectionError("Check Point topology references exceed the record limit.")
                child = internals.get((domain, child_uid))
                if duplicates[child_uid] != 1 or child is None:
                    counts["ambiguous_or_missing_internal_topologies"] += 1
                    continue
                fields = {key: value for key in ("dmz", "networkbehind", "specificnetwork")
                          if isinstance(value := child.get(key), str) and _SCALAR.fullmatch(value)}
                if _UUID.fullmatch(fields.get("specificnetwork", "")):
                    fields["specificnetwork"] = resolve_ref(fields["specificnetwork"], domain)
                children.append({"uid": child_uid, "fields": fields})
            if children:
                item["internal_settings"] = children
            branches[(domain, root)].append(item)
    return branches


def enrich_interface_settings(active, gateways, resolve_ref):
    """Attach explicit links to unique scoped interfaces as unverified evidence.

    gateways maps (domain ID, CPM object ID) to the reconstructed object.
    Network-level settings require an explicit network link and matching owner.
    """
    counts = Counter()
    settings = {table: _unique_rows(active.get(table, ())) for table in _FIELDS}
    topology_branches = _topology_branches(active, resolve_ref, counts)
    topology_occurrences = 0
    links = defaultdict(list)
    for table, owner_field, target_field, target_table in _RELATIONS:
        for row in active.get(table, ()):
            domain, owner, target = row.get("domainid"), row.get(owner_field), row.get(target_field)
            if not domain or not owner or not target:
                counts["invalid_setting_links"] += 1
                continue
            setting = settings[target_table].get((domain, target))
            if not setting:
                counts["unresolved_setting_links"] += 1
                continue
            fields = {field: value for field in _FIELDS[target_table]
                      if isinstance(value := setting.get(field), str) and _SCALAR.fullmatch(value)}
            reference_fields = {
                "securityzonesettings_data": ("calculatedsecurityzone", "specificsecurityzone"),
                "networkantispoofingsettings_data": ("excludednetwork",),
            }
            for field in reference_fields.get(target_table, ()):
                if field in fields and _UUID.fullmatch(fields[field]):
                    fields[field] = resolve_ref(fields[field], domain)
            evidence = {"source_table": target_table, "uid": target, "fields": fields}
            if target_table == "networktopologysettings_data" and (domain, target) in topology_branches:
                evidence["topology_branches"] = topology_branches[(domain, target)]
            links[(owner_field, domain, owner)].append(evidence)

    interfaces = _unique_rows(active.get("networkinterface_data", ()))
    networks = _unique_rows(active.get("gatewaynetwork_data", ()))
    for (domain, uid), row in interfaces.items():
        owner, name = row.get("gatewayowner"), row.get("name")
        gateway = gateways.get((domain, owner))
        if not gateway or not name:
            counts["unmatched_interfaces"] += 1
            continue
        matches = [item for item in gateway.get("interfaces", ()) if item.get("name") == name]
        if len(matches) != 1:
            counts["unmatched_or_ambiguous_interfaces"] += 1
            continue
        target = matches[0]
        conflict = False
        for field, native in (("ipv4-address", "ipv4address"), ("ipv6-address", "ipv6address")):
            left, right = _address(target.get(field)), _address(row.get(native))
            if left and right and not left.is_unspecified and not right.is_unspecified and left != right:
                conflict = True
        if conflict:
            counts["address_conflicts"] += 1
            continue
        evidence = list(links.get(("networkinterface_objid", domain, uid), ()))
        fields = _interface_fields(row)
        supplied = {}
        if fields:
            counts["interface_field_candidates"] += 1
            # Preserve explicit FWSET values, including false flags and VLAN zero.
            settings = target.setdefault("backup-interface-settings", {})
            for field in ("dualwan", "dynamicip", "enableoverlappingnat", "forcepolicy", "shared", "numbered",
                          "vpnvirtualtunnelitf"):
                if field in fields and field not in settings:
                    settings[field] = fields[field] == "t"
                    supplied[field] = "networkinterface_data." + field
            if "vlantag" in fields and "vlan_id" not in settings:
                settings["vlan_id"] = int(fields["vlantag"])
                supplied["vlan_id"] = "networkinterface_data.vlantag"
            if not settings:
                target.pop("backup-interface-settings", None)
        network_id = row.get("gatewaynetwork")
        network = networks.get((domain, network_id))
        if network and network.get("gatewayowner") == owner:
            evidence.extend(links.get(("gatewaynetwork_objid", domain, network_id), ()))
        elif network_id:
            counts["unresolved_network_owners"] += 1
        if evidence or fields:
            for setting in evidence:
                for branch in setting.get("topology_branches", ()):
                    topology_occurrences += 1 + len(branch.get("internal_settings", ()))
                    if topology_occurrences > _MAX_TOPOLOGY_OCCURRENCES:
                        raise CollectionError("Check Point topology references exceed the record limit.")
            target["backup-normalized-interface-evidence"] = {
                "semantics": "scoped-candidate-links-revision-unverified",
                "interface_uid": uid,
                "settings": evidence,
            }
            if fields:
                target["backup-normalized-interface-evidence"]["source_fields"] = {
                    "source_table": "networkinterface_data", "fields": fields, "supplied_fields": supplied,
                }
            counts["enriched_interfaces"] += 1
    return dict(counts)
