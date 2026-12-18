"""Reconstruct Check Point management objects and policies from CPM COPY tables."""

from __future__ import annotations

from collections import defaultdict
import ipaddress
from typing import Any

from .backup_fwset import FWSETParseError, parse_fwset

_BUILTIN_DOMAIN_PRIORITY = {
    "41e821a0-3720-11e3-aa6e-0800200c9fde": 0,  # SMC User (LOCALDOMAIN)
    "1e294ce0-367a-11e3-aa6e-0800200c9a66": 1,  # Global
    "a0bbbc99-adef-4ef8-bb6d-defdefdefdef": 2,  # Check Point Data
    "a0eebc99-afed-4ef8-bb6d-fedfedfedfed": 3,  # System Data
}

_PRIMARY_OBJECT_TABLES = frozenset({
    "network_objects",
    "services",
    "times",
    "communities",
    "globals",
    "cluster_members",
})

# Map (cpmitype, cpmitable) -> (command, api_type)
_OBJECT_DISPATCH: dict[tuple[str, str], tuple[str, str]] = {
    ("host", "network_objects"): ("show-hosts", "host"),
    ("network", "network_objects"): ("show-networks", "network"),
    ("machines_range", "network_objects"): ("show-address-ranges", "address-range"),
    ("address_range", "network_objects"): ("show-address-ranges", "address-range"),
    ("multicast_address_range", "network_objects"): ("show-address-ranges", "multicast-address-range"),
    ("domain", "network_objects"): ("show-dns-domains", "dns-domain"),
    ("group", "network_objects"): ("show-groups", "group"),
    ("group_with_exclusion", "network_objects"): ("show-groups-with-exclusion", "group-with-exclusion"),
    ("security_zone_obj", "network_objects"): ("show-security-zones", "security-zone"),
    ("dynamic_object", "network_objects"): ("show-dynamic-objects", "dynamic-object"),
    ("gateway_ckp", "network_objects"): ("show-gateways-and-servers", "simple-gateway"),
    ("simple_gateway", "network_objects"): ("show-gateways-and-servers", "simple-gateway"),
    ("gateway_plain", "network_objects"): ("show-gateways-and-servers", "simple-gateway"),
    ("checkpoint_host", "network_objects"): ("show-gateways-and-servers", "simple-gateway"),
    ("cluster_member", "network_objects"): ("show-gateways-and-servers", "simple-gateway"),
    ("gateway_cluster", "network_objects"): ("show-simple-clusters", "simple-cluster"),
    ("simple_cluster", "network_objects"): ("show-simple-clusters", "simple-cluster"),
    ("vsx_cluster", "network_objects"): ("show-simple-clusters", "simple-cluster"),
    ("externally_managed", "network_objects"): ("show-interoperable-devices", "interoperable-device"),
    ("interoperable_device", "network_objects"): ("show-interoperable-devices", "interoperable-device"),
    ("tcp", "services"): ("show-services-tcp", "service-tcp"),
    ("udp", "services"): ("show-services-udp", "service-udp"),
    ("icmp", "services"): ("show-services-icmp", "service-icmp"),
    ("icmp6", "services"): ("show-services-icmp6", "service-icmp6"),
    ("sctp", "services"): ("show-services-sctp", "service-sctp"),
    ("other", "services"): ("show-services-other", "service-other"),
    ("rpc", "services"): ("show-services-rpc", "service-rpc"),
    ("dce_rpc", "services"): ("show-services-dce-rpc", "service-dce-rpc"),
    ("group", "services"): ("show-service-groups", "service-group"),
    ("time", "times"): ("show-times", "time"),
    ("time_group", "times"): ("show-time-groups", "time-group"),
    ("intranet_community", "communities"): ("show-vpn-communities", "vpn-community"),
    ("sr_community", "communities"): ("show-vpn-communities", "vpn-community"),
    ("remote_access_community", "communities"): ("show-vpn-communities", "vpn-community"),
}


def _safe_fwset(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = parse_fwset(raw)
    except FWSETParseError:
        return {}
    if isinstance(parsed, dict):
        return parsed
    if isinstance(parsed, list):
        return {"_items": parsed}
    return {}


def _prefix_len_v4(netmask: str | None) -> int | None:
    if not netmask or not isinstance(netmask, str):
        return None
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{netmask.strip()}").prefixlen
    except ValueError:
        return None


def _prefix_len_v6(netmask6: str | None) -> int | None:
    if not netmask6 or not isinstance(netmask6, str):
        return None
    val = netmask6.strip()
    if val.isdigit():
        num = int(val)
        return num if 0 <= num <= 128 else None
    try:
        return ipaddress.IPv6Network(f"::/{val}").prefixlen
    except ValueError:
        return None


def _extract_fwset_refs(value: Any) -> list[dict[str, str]]:
    """Collect ReferenceObject entries from a parsed FWSET value."""
    refs: list[dict[str, str]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("_type") == "ReferenceObject" or ("Uid" in node and "Name" in node):
                uid = str(node.get("Uid") or "").strip().lower()
                name = str(node.get("Name") or "").strip()
                if uid or name:
                    refs.append({"uid": uid, "name": name or uid})
                return
            for child in node.values():
                if isinstance(child, (dict, list)):
                    walk(child)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(value)
    return refs


def _normalize_api_type(cpmitype: str | None, cpmitable: str | None) -> str:
    ct = (cpmitype or "").strip().lower()
    tbl = (cpmitable or "").strip().lower()
    mapped = _OBJECT_DISPATCH.get((ct, tbl))
    if mapped:
        return mapped[1]
    if ct:
        return ct.replace("_", "-")
    return "unknown"


class _ObjectIndex:
    """Domain-aware UID index across active dleobjectderef_data and dbindexnetworkobject_data."""

    def __init__(
        self,
        deref_rows: list[dict[str, Any]],
        net_rows: list[dict[str, Any]],
        domains_by_id: dict[str, dict[str, Any]],
    ) -> None:
        self.domains_by_id = domains_by_id
        self.by_scoped_uid: dict[tuple[str, str], dict[str, Any]] = {}
        self.by_uid: dict[str, dict[str, Any]] = {}
        self.net_by_scoped_uid: dict[tuple[str, str], dict[str, Any]] = {}
        self.primary_rows: list[dict[str, Any]] = []

        for row in net_rows:
            uid = row.get("objid")
            dom = row.get("domainid") or ""
            if uid:
                self.net_by_scoped_uid[(dom, uid)] = row

        for row in deref_rows:
            uid = row.get("objid")
            dom = row.get("domainid") or ""
            tbl = (row.get("cpmitable") or "").strip().lower()
            if not uid:
                continue
            is_primary = tbl in _PRIMARY_OBJECT_TABLES
            key = (dom, uid)
            existing = self.by_scoped_uid.get(key)
            if existing is None or (is_primary and (existing.get("cpmitable") or "").lower() not in _PRIMARY_OBJECT_TABLES):
                self.by_scoped_uid[key] = row
            cur_best = self.by_uid.get(uid)
            if cur_best is None:
                self.by_uid[uid] = row
            else:
                cur_prio = _BUILTIN_DOMAIN_PRIORITY.get(cur_best.get("domainid") or "", 99)
                new_prio = _BUILTIN_DOMAIN_PRIORITY.get(dom, 99)
                cur_prim = (cur_best.get("cpmitable") or "").lower() in _PRIMARY_OBJECT_TABLES
                if (is_primary and not cur_prim) or (is_primary == cur_prim and new_prio < cur_prio):
                    self.by_uid[uid] = row

        for row in self.by_scoped_uid.values():
            tbl = (row.get("cpmitable") or "").strip().lower()
            if tbl in _PRIMARY_OBJECT_TABLES and (row.get("cpmitype") or "").strip():
                self.primary_rows.append(row)

    def lookup(self, uid: str, domain_id: str | None = None) -> dict[str, Any] | None:
        if domain_id:
            row = self.by_scoped_uid.get((domain_id, uid))
            if row is not None:
                return row
        return self.by_uid.get(uid)

    def resolve_ref(
        self,
        uid: str,
        domain_id: str | None = None,
        *,
        name_hint: str | None = None,
    ) -> dict[str, Any]:
        uid_norm = str(uid).strip().lower()
        if uid_norm == "97aeb369-9aea-11d5-bd16-0090272ccb30":
            return {"uid": uid_norm, "name": "Any", "type": "CpmiAnyObject"}
        if uid_norm == "97aeb368-9aea-11d5-bd16-0090272ccb30":
            return {"uid": uid_norm, "name": "Original", "type": "Original"}
        row = self.lookup(uid_norm, domain_id)
        if row is None:
            return {"uid": uid_norm, "name": name_hint or uid_norm, "type": "unknown"}
        return {
            "uid": uid_norm,
            "name": row.get("name") or name_hint or uid_norm,
            "type": _normalize_api_type(row.get("cpmitype"), row.get("cpmitable")),
        }

    def domain_meta(self, domain_id: str | None) -> dict[str, str] | None:
        if not domain_id:
            return None
        dom = self.domains_by_id.get(domain_id)
        if dom is None:
            return {"uid": domain_id, "name": domain_id}
        return {"uid": domain_id, "name": dom.get("name") or domain_id}


def _build_api_object(row: dict[str, Any], index: _ObjectIndex) -> tuple[str, dict[str, Any]] | None:
    uid = row.get("objid")
    if not uid:
        return None
    ct = (row.get("cpmitype") or "").strip().lower()
    tbl = (row.get("cpmitable") or "").strip().lower()
    dispatch = _OBJECT_DISPATCH.get((ct, tbl))
    command = dispatch[0] if dispatch else "show-objects"
    api_type = dispatch[1] if dispatch else _normalize_api_type(ct, tbl)

    dom_id = row.get("domainid")
    fw = _safe_fwset(row.get("fwset"))
    net = index.net_by_scoped_uid.get((dom_id or "", uid)) or {}

    obj: dict[str, Any] = {
        "uid": uid,
        "name": row.get("name") or fw.get("name") or uid,
        "type": api_type,
    }
    dom_meta = index.domain_meta(dom_id)
    if dom_meta:
        obj["domain"] = dom_meta
    if fw.get("comments"):
        obj["comments"] = str(fw["comments"])
    if fw.get("color"):
        obj["color"] = str(fw["color"])

    if api_type == "host":
        ip4 = fw.get("ipaddr") or net.get("ipaddr")
        ip6 = fw.get("ipaddr6") or net.get("ipaddr6")
        if isinstance(ip4, str) and ip4:
            obj["ipv4-address"] = ip4
        if isinstance(ip6, str) and ip6:
            obj["ipv6-address"] = ip6
    elif api_type == "network":
        ip4 = fw.get("ipaddr") or net.get("ipaddr")
        mask4 = fw.get("netmask") or net.get("netmask")
        ip6 = fw.get("ipaddr6") or net.get("ipaddr6")
        mask6 = fw.get("netmask6") or net.get("netmask6")
        if isinstance(ip4, str) and ip4:
            obj["subnet4"] = ip4
        plen4 = _prefix_len_v4(mask4 if isinstance(mask4, str) else None)
        if plen4 is not None:
            obj["mask-length4"] = plen4
        if isinstance(ip6, str) and ip6:
            obj["subnet6"] = ip6
        plen6 = _prefix_len_v6(mask6 if isinstance(mask6, str) else None)
        if plen6 is not None:
            obj["mask-length6"] = plen6
    elif api_type in ("address-range", "multicast-address-range"):
        first4 = fw.get("ipaddr_first")
        last4 = fw.get("ipaddr_last")
        if isinstance(first4, str) and first4:
            obj["ipv4-address-first"] = first4
        if isinstance(last4, str) and last4:
            obj["ipv4-address-last"] = last4
    elif api_type == "dns-domain":
        fqdn = fw.get("fully_qualified_domain_name") or obj["name"]
        obj["domain-name"] = str(fqdn)
        obj["fqdn"] = str(fqdn)
    elif api_type in ("group", "service-group", "time-group"):
        raw_refs = _extract_fwset_refs(fw.get("_items") or fw.get("members") or fw)
        obj["members"] = [
            index.resolve_ref(ref["uid"], dom_id, name_hint=ref["name"])
            for ref in raw_refs
            if ref["uid"]
        ]
    elif api_type == "group-with-exclusion":
        inc = _extract_fwset_refs(fw.get("include"))
        exc = _extract_fwset_refs(fw.get("except"))
        if inc:
            obj["include"] = index.resolve_ref(inc[0]["uid"], dom_id, name_hint=inc[0]["name"])
        if exc:
            obj["except"] = index.resolve_ref(exc[0]["uid"], dom_id, name_hint=exc[0]["name"])
    elif api_type in ("service-tcp", "service-udp"):
        obj["protocol"] = "tcp" if api_type == "service-tcp" else "udp"
        if fw.get("port") is not None:
            obj["port"] = str(fw["port"])
        if fw.get("src_port") is not None:
            obj["source-port"] = str(fw["src_port"])
        if isinstance(fw.get("timeout"), str) and fw["timeout"].isdigit():
            obj["session-timeout"] = int(fw["timeout"])
    elif api_type == "service-icmp":
        obj["protocol"] = "icmp"
        if fw.get("icmp_type") is not None:
            obj["icmp-type"] = fw["icmp_type"]
        if fw.get("icmp_code") is not None:
            obj["icmp-code"] = fw["icmp_code"]
    elif api_type.startswith("service-"):
        if fw.get("port") is not None:
            obj["port"] = str(fw["port"])
        if fw.get("protocol") is not None:
            obj["ip-protocol"] = str(fw["protocol"])
        if fw.get("match_exp") is not None:
            obj["match"] = str(fw["match_exp"])
    elif api_type in ("simple-gateway", "simple-cluster", "interoperable-device"):
        ip4 = fw.get("ipaddr") or fw.get("mgmt_ip") or net.get("ipaddr")
        if isinstance(ip4, str) and ip4:
            obj["ipv4-address"] = ip4
            obj["address"] = ip4
        if api_type == "simple-cluster":
            members = _extract_fwset_refs(fw.get("cluster_members") or fw.get("_items"))
            if members:
                obj["members"] = [
                    index.resolve_ref(ref["uid"], dom_id, name_hint=ref["name"])
                    for ref in members if ref["uid"]
                ]
    elif api_type == "vpn-community":
        obj["community-type"] = "star" if ct == "star_vpn_community" else "meshed" if ct == "intranet_community" else ct
        gateways = _extract_fwset_refs(fw.get("gateways") or fw.get("_items"))
        if gateways:
            obj["participating-gateways"] = [
                index.resolve_ref(ref["uid"], dom_id, name_hint=ref["name"])
                for ref in gateways if ref["uid"]
            ]

    return command, obj


def _build_eli_tree(
    elis: list[dict[str, Any]],
    sections_by_id: dict[str, dict[str, Any]],
    rules_by_id: dict[str, dict[str, Any]],
    section_type: str,
    build_rule_fn,
) -> list[dict[str, Any]]:
    """Reconstruct ordered section/rule hierarchy from rulebaseentitylocalinstance_data."""
    by_parent_eli: dict[str | None, list[dict[str, Any]]] = defaultdict(list)
    eli_ids = {eli.get("objid") for eli in elis if eli.get("objid")}
    for eli in elis:
        parent = eli.get("parenteli")
        if parent not in eli_ids:
            parent = None
        by_parent_eli[parent].append(eli)

    for bucket in by_parent_eli.values():
        bucket.sort(key=lambda item: (item.get("position_") or "", item.get("objid") or ""))

    rule_counter = 0

    def walk(parent_eli_id: str | None) -> list[dict[str, Any]]:
        nonlocal rule_counter
        entries: list[dict[str, Any]] = []
        for eli in by_parent_eli.get(parent_eli_id, ()):
            entity_id = eli.get("entity")
            if not entity_id:
                continue
            etype = (eli.get("entitytype") or "").upper()
            if etype == "SECTION" or entity_id in sections_by_id:
                sec = sections_by_id.get(entity_id, {})
                children = walk(eli.get("objid"))
                sec_name = sec.get("name")
                if sec_name:
                    entries.append({
                        "uid": entity_id,
                        "name": sec_name,
                        "type": section_type,
                        "rulebase": children,
                    })
                else:
                    # Unnamed root/default container section: flatten its ordered children
                    entries.extend(children)
            else:
                rule_row = rules_by_id.get(entity_id)
                if rule_row is None:
                    continue
                rule_counter += 1
                entries.append(build_rule_fn(rule_row, eli, rule_counter))
        return entries

    return walk(None)


def build_management_responses(active: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Transform active revision-filtered CPM rows into checkpoint-export-v1 responses."""
    domains_by_id = {
        row["objid"]: row for row in active.get("domainbase_data", ()) if row.get("objid")
    }
    index = _ObjectIndex(
        active.get("dleobjectderef_data", []),
        active.get("dbindexnetworkobject_data", []),
        domains_by_id,
    )

    responses: list[dict[str, Any]] = []

    # 1. Domains
    if domains_by_id:
        responses.append({
            "command": "show-domains",
            "data": {
                "objects": [
                    {
                        "uid": row["objid"],
                        "name": row.get("name") or row["objid"],
                        "type": "domain",
                        "domain-type": row.get("domaintype"),
                    }
                    for row in domains_by_id.values()
                ]
            },
        })

    # 2. Typed objects from primary tables + any referenced objects
    by_command: dict[str, list[dict[str, Any]]] = defaultdict(list)
    emitted_keys: set[tuple[str, str]] = set()
    for row in index.primary_rows:
        built = _build_api_object(row, index)
        if built is None:
            continue
        cmd, obj = built
        by_command[cmd].append(obj)
        emitted_keys.add((row.get("domainid") or "", row["objid"]))

    # Index actions, layers, sections, rules, NAT fields
    actions_by_id = {
        row["objid"]: row for row in active.get("rulebaseaction_data", ()) if row.get("objid")
    }
    containers_by_id = {
        row["objid"]: row for row in active.get("accesspolicycontainer_data", ()) if row.get("objid")
    }
    layers_by_id = {
        row["objid"]: row for row in active.get("accessctrlrulebase_data", ()) if row.get("objid")
    }
    access_sections_by_id = {
        row["objid"]: row for row in active.get("accessctrlsection_data", ()) if row.get("objid")
    }
    access_rules_by_id = {
        row["objid"]: row for row in active.get("accessctrlrule_data", ()) if row.get("objid")
    }
    nat_policies_by_id = {
        row["objid"]: row for row in active.get("natpolicy_data", ()) if row.get("objid")
    }
    nat_rulebases_by_id = {
        row["objid"]: row for row in active.get("natrulebase_data", ()) if row.get("objid")
    }
    nat_sections_by_id = {
        row["objid"]: row for row in active.get("natsection_data", ()) if row.get("objid")
    }
    nat_rules_by_id = {
        row["objid"]: row for row in active.get("natrule_data", ()) if row.get("objid")
    }

    policy_layers_map: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for row in active.get("ct_policy_with_layers_layers_data", ()):
        owner = row.get("owner_id")
        layer_id = row.get("layers")
        if owner and layer_id:
            try:
                order = int(row.get("layer_order") or 0)
            except (TypeError, ValueError):
                order = 0
            policy_layers_map[owner].append((order, layer_id))
    for items in policy_layers_map.values():
        items.sort(key=lambda pair: pair[0])

    elis_by_owner: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for eli in active.get("rulebaseentitylocalinstance_data", ()):
        owner = eli.get("owner")
        if owner:
            elis_by_owner[owner].append(eli)

    # NAT relation tables: owner_id -> list of target UIDs
    nat_field_map = {
        "ct_nat_rule_original_src_data": ("originalsrc", "original-source"),
        "ct_nat_rule_original_dst_data": ("originaldst", "original-destination"),
        "ct_nat_rule_original_svc_data": ("originalsvc", "original-service"),
        "ct_nat_rule_translated_src_data": ("translatedsrc", "translated-source"),
        "ct_nat_rule_translated_dst_data": ("translateddst", "translated-destination"),
        "ct_nat_rule_translated_svc_data": ("translatedsvc", "translated-service"),
        "ct_nat_rule_install_on_targets_data": ("installontargets", "install-on"),
    }
    nat_relations: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for tbl, (col, api_field) in nat_field_map.items():
        for row in active.get(tbl, ()):
            owner = row.get("owner_id")
            val = row.get(col)
            if owner and val:
                nat_relations[owner][api_field].append(val)

    # 3. Packages + Access & NAT rulebases
    packages_payload: list[dict[str, Any]] = []
    emitted_access_layers: set[str] = set()
    emitted_nat_rulebases: set[str] = set()

    def build_access_rule(rule_row: dict[str, Any], eli: dict[str, Any], rule_num: int) -> dict[str, Any]:
        dom_id = rule_row.get("domainid")
        enabled = eli.get("enabled") == "t" and eli.get("effectivelyenabled", "t") != "f"
        action_id = rule_row.get("ruleactionsetting_action")
        action_row = actions_by_id.get(action_id or "")
        action_val: Any = (
            {
                "uid": action_id,
                "name": action_row.get("displayname") or action_row.get("name") or action_id,
                "type": "rulebase-action",
            }
            if action_id and action_row
            else (index.resolve_ref(action_id, dom_id) if action_id else None)
        )
        track_id = rule_row.get("track")
        track_val = index.resolve_ref(track_id, dom_id) if track_id else None

        def refs(field_name: str) -> list[dict[str, Any]]:
            raw_list = rule_row.get(field_name)
            if not isinstance(raw_list, list):
                return []
            return [index.resolve_ref(uid, dom_id) for uid in raw_list]

        rule_obj: dict[str, Any] = {
            "uid": rule_row["objid"],
            "name": rule_row.get("name") or "",
            "type": "access-rule",
            "rule-number": rule_num,
            "enabled": enabled,
            "source": refs("srcs"),
            "destination": refs("dsts"),
            "service": refs("svcs"),
            "source-negate": rule_row.get("src_negated") == "t",
            "destination-negate": rule_row.get("dst_negated") == "t",
            "service-negate": rule_row.get("svc_negated") == "t",
            "action": action_val,
            "track": track_val,
            "vpn": refs("vpn"),
            "time": refs("timeobjects"),
            "install-on": refs("installontargets"),
        }
        apps = refs("applications")
        if apps:
            rule_obj["services-and-applications"] = apps
        if rule_row.get("comments"):
            rule_obj["comments"] = rule_row["comments"]
        inline_id = rule_row.get("inlinelayer")
        if inline_id:
            inline_layer = layers_by_id.get(inline_id)
            rule_obj["inline-layer"] = {
                "uid": inline_id,
                "name": inline_layer.get("name") if inline_layer else inline_id,
                "type": "access-layer",
            }
        return rule_obj

    def build_nat_rule(rule_row: dict[str, Any], eli: dict[str, Any], rule_num: int) -> dict[str, Any]:
        uid = rule_row["objid"]
        dom_id = rule_row.get("domainid")
        enabled = eli.get("enabled") == "t" and eli.get("effectivelyenabled", "t") != "f"
        rels = nat_relations.get(uid, {})
        method = (rule_row.get("natmethod") or "").strip().lower() or None
        nat_obj: dict[str, Any] = {
            "uid": uid,
            "name": rule_row.get("name") or "",
            "type": "nat-rule",
            "rule-number": rule_num,
            "enabled": enabled,
            "method": method,
            "auto-generated": rule_row.get("autogenerated") == "t",
            "original-source": [index.resolve_ref(u, dom_id) for u in rels.get("original-source", ())],
            "original-destination": [index.resolve_ref(u, dom_id) for u in rels.get("original-destination", ())],
            "original-service": [index.resolve_ref(u, dom_id) for u in rels.get("original-service", ())],
            "translated-source": [index.resolve_ref(u, dom_id) for u in rels.get("translated-source", ())],
            "translated-destination": [index.resolve_ref(u, dom_id) for u in rels.get("translated-destination", ())],
            "translated-service": [index.resolve_ref(u, dom_id) for u in rels.get("translated-service", ())],
            "install-on": [index.resolve_ref(u, dom_id) for u in rels.get("install-on", ())],
        }
        if rule_row.get("comments"):
            nat_obj["comments"] = rule_row["comments"]
        return nat_obj

    for pkg in active.get("policypackage_data", ()):
        pkg_uid = pkg.get("objid")
        if not pkg_uid:
            continue
        pkg_name = pkg.get("name") or pkg_uid
        pkg_dom_id = pkg.get("domainid")
        dom_meta = index.domain_meta(pkg_dom_id)
        container = containers_by_id.get(pkg.get("accesspolicycontainer") or "")
        access_policy_id = container.get("accesspolicy") if container else None
        nat_policy_id = container.get("natpolicy") if container else None

        pkg_layers: list[dict[str, Any]] = []
        if access_policy_id:
            for _, layer_id in policy_layers_map.get(access_policy_id, ()):
                layer_row = layers_by_id.get(layer_id)
                if layer_row is None:
                    continue
                layer_name = layer_row.get("name") or layer_id
                pkg_layers.append({"uid": layer_id, "name": layer_name, "type": "access-layer"})
                if layer_id not in emitted_access_layers:
                    emitted_access_layers.add(layer_id)
                    rulebase = _build_eli_tree(
                        elis_by_owner.get(layer_id, []),
                        access_sections_by_id,
                        access_rules_by_id,
                        "access-section",
                        build_access_rule,
                    )
                    responses.append({
                        "command": "show-access-rulebase",
                        "domain": dom_meta["name"] if dom_meta else None,
                        "domain_uid": pkg_dom_id,
                        "package": pkg_name,
                        "package_uid": pkg_uid,
                        "layer": layer_name,
                        "layer_uid": layer_id,
                        "data": {
                            "uid": layer_id,
                            "name": layer_name,
                            "package": pkg_name,
                            "package-uid": pkg_uid,
                            "firewall": layer_row.get("firewallon") == "t",
                            "applications-and-url-filtering": layer_row.get("applicationssiteson") == "t",
                            "shared": layer_row.get("sharedlayer") == "t",
                            "implicit-cleanup-action": "drop" if layer_row.get("implicitcleanupdrop") == "t" else "accept",
                            "rulebase": rulebase,
                        },
                    })

        if nat_policy_id:
            nat_pol = nat_policies_by_id.get(nat_policy_id)
            nat_rb_id = nat_pol.get("rulebase") if nat_pol else None
            if nat_rb_id and nat_rb_id not in emitted_nat_rulebases:
                emitted_nat_rulebases.add(nat_rb_id)
                nat_rb_row = nat_rulebases_by_id.get(nat_rb_id, {})
                nat_name = nat_rb_row.get("name") or nat_pol.get("name") or pkg_name
                nat_rulebase = _build_eli_tree(
                    elis_by_owner.get(nat_rb_id, []),
                    nat_sections_by_id,
                    nat_rules_by_id,
                    "nat-section",
                    build_nat_rule,
                )
                responses.append({
                    "command": "show-nat-rulebase",
                    "domain": dom_meta["name"] if dom_meta else None,
                    "domain_uid": pkg_dom_id,
                    "package": pkg_name,
                    "package_uid": pkg_uid,
                    "data": {
                        "uid": nat_rb_id,
                        "name": nat_name,
                        "package": pkg_name,
                        "package-uid": pkg_uid,
                        "rulebase": nat_rulebase,
                    },
                })

        pkg_targets = pkg.get("installationtargets")
        targets = (
            [index.resolve_ref(u, pkg_dom_id) for u in pkg_targets]
            if isinstance(pkg_targets, list)
            else []
        )
        pkg_obj: dict[str, Any] = {
            "uid": pkg_uid,
            "name": pkg_name,
            "type": "package",
            "access": pkg.get("useaccesspolicy") == "t",
            "nat-policy": pkg.get("usenatpolicy") == "t",
            "access-layers": pkg_layers,
            "installation-targets": targets,
        }
        if dom_meta:
            pkg_obj["domain"] = dom_meta
        packages_payload.append(pkg_obj)

    if packages_payload:
        responses.append({"command": "show-packages", "data": {"objects": packages_payload}})

    # Emit any remaining access layers (e.g. inline layers not directly listed in ct_policy_with_layers)
    for layer_id, layer_row in layers_by_id.items():
        if layer_id in emitted_access_layers:
            continue
        elis = elis_by_owner.get(layer_id)
        if not elis:
            continue
        dom_id = layer_row.get("domainid")
        dom_meta = index.domain_meta(dom_id)
        layer_name = layer_row.get("name") or layer_id
        rulebase = _build_eli_tree(
            elis,
            access_sections_by_id,
            access_rules_by_id,
            "access-section",
            build_access_rule,
        )
        responses.append({
            "command": "show-access-rulebase",
            "domain": dom_meta["name"] if dom_meta else None,
            "domain_uid": dom_id,
            "layer": layer_name,
            "layer_uid": layer_id,
            "data": {
                "uid": layer_id,
                "name": layer_name,
                "rulebase": rulebase,
            },
        })

    # Emit object commands in deterministic order
    for cmd in sorted(by_command):
        responses.append({"command": cmd, "data": {"objects": by_command[cmd]}})

    return responses
