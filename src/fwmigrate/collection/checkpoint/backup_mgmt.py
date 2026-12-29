"""Reconstruct Check Point management objects and policies from CPM COPY tables."""

from __future__ import annotations

from collections import Counter, defaultdict
import ipaddress
import re
from typing import Any

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text

from .backup_fwset import FWSETParseError, parse_fwset
from .backup_gateway_settings import gateway_settings_evidence
from .backup_interface_settings import enrich_interface_settings
from .backup_normalized_objects import fill_missing_object_fields, normalized_object_evidence
from .backup_service_ports import service_port_evidence
from .backup_vpn_proposals import build_exchange_index, community_exchange_evidence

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
    "identity_roles",
    "ad_users",
    "ad_groups",
    "users",
    "cp_administrators",
})

_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
MAX_SECURITY_REFERENCE_OCCURRENCES = 100_000
MAX_UNMATCHED_NAT_OWNERS = 2048


def _uid(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if value.startswith("{") and value.endswith("}"):
        value = value[1:-1]
    return value.lower() if _UUID.fullmatch(value) else None


def _source_uid(row: dict[str, Any]) -> str | None:
    return _uid(row.get("checkpointobjid")) or _uid(row.get("objid"))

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
    ("dynamic_net_obj", "network_objects"): ("show-dynamic-objects", "dynamic-object"),
    ("hostname", "network_objects"): ("show-dns-domains", "dns-domain"),
    ("gateway_ckp", "network_objects"): ("show-gateways-and-servers", "simple-gateway"),
    ("gateway", "network_objects"): ("show-gateways-and-servers", "simple-gateway"),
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
    ("icmpv6", "services"): ("show-services-icmp6", "service-icmp6"),
    ("sctp", "services"): ("show-services-sctp", "service-sctp"),
    ("other", "services"): ("show-services-other", "service-other"),
    ("rpc", "services"): ("show-services-rpc", "service-rpc"),
    ("dce_rpc", "services"): ("show-services-dce-rpc", "service-dce-rpc"),
    ("dcerpc", "services"): ("show-services-dce-rpc", "service-dce-rpc"),
    ("tcp_subservice", "services"): ("show-services-tcp", "service-tcp"),
    ("tcp_citrix", "services"): ("show-services-citrix-tcp", "service-citrix-tcp"),
    ("gtp_v0", "services"): ("show-services-gtp", "service-gtp"),
    ("gtp_v1", "services"): ("show-services-gtp", "service-gtp"),
    ("gtp_v2", "services"): ("show-services-gtp", "service-gtp"),
    ("gtp", "services"): ("show-services-gtp", "service-gtp"),
    ("gtp_mm_v0", "services"): ("show-services-gtp", "service-gtp"),
    ("gtp_mm_v1", "services"): ("show-services-gtp", "service-gtp"),
    ("group", "services"): ("show-service-groups", "service-group"),
    ("time", "times"): ("show-times", "time"),
    ("scheduled_event", "times"): ("show-times", "time"),
    ("scheduled-event", "times"): ("show-times", "time"),
    ("time_group", "times"): ("show-time-groups", "time-group"),
    ("intranet_community", "communities"): ("show-vpn-communities", "vpn-community"),
    ("sr_community", "communities"): ("show-vpn-communities", "vpn-community"),
    ("remote_access_community", "communities"): ("show-vpn-communities", "vpn-community"),
    ("identity_role", "identity_roles"): ("show-access-roles", "access-role"),
    ("ad_user", "ad_users"): ("show-users", "user"),
    ("ad_group", "ad_groups"): ("show-user-groups", "user-group"),
    ("user", "users"): ("show-users", "user"),
    ("usrgroup", "users"): ("show-user-groups", "user-group"),
    ("administrator_profile", "cp_administrators"): ("show-permission-profiles", "permission-profile"),
}


def _safe_fwset(raw: str | None) -> dict[str, Any] | None:
    if not raw:
        return {}
    try:
        parsed = parse_fwset(raw)
    except FWSETParseError:
        return None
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
            if (node.get("_type") == "ReferenceObject" or ("Uid" in node and "Name" in node)
                    or ("uid" in node and "name" in node and "table" in node)):
                uid = _uid(node.get("Uid") or node.get("uid")) or ""
                name = str(node.get("Name") or node.get("name") or "").strip()
                if uid or name:
                    refs.append({"uid": uid, "name": name or uid, "table": str(node.get("Table") or node.get("table") or "")})
                return
            for child in node.values():
                if isinstance(child, (dict, list)):
                    walk(child)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(value)
    return refs


def _fwset_flag(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return {"t": True, "f": False, "true": True, "false": False}.get(value.lower())
    return None


def _fwset_scalar(value: Any) -> str | None:
    if isinstance(value, str) and len(value) <= 128 and re.fullmatch(r"[A-Za-z0-9_. /:+-]+", value):
        return value
    return None


def _fwset_entries(value: Any):
    """Handle named, anonymous and repeated list entries without walking metadata."""
    if isinstance(value, list):
        for item in value:
            yield from _fwset_entries(item)
    elif isinstance(value, dict):
        if any(key in value for key in ("officialname", "name", "interface_name", "ipaddr", "ipaddr6")):
            yield value
        else:
            for key, item in value.items():
                if key not in {"admininfo", "_type"}:
                    yield from _fwset_entries(item)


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
        port_rows: list[dict[str, Any]] = (),
        gateway_views: list[dict[str, Any]] = (),
        app_rows: list[dict[str, Any]] = (),
    ) -> None:
        self.domains_by_id = domains_by_id
        self.by_scoped_uid: dict[tuple[str, str], dict[str, Any]] = {}
        self.by_uid: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.net_by_scoped_uid: dict[tuple[str, str], dict[str, Any]] = {}
        self.ports_by_owner: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        self.gateway_views_by_owner: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        self.primary_rows: list[dict[str, Any]] = []
        self.app_by_scoped_uid = {
            (row.get("domainid") or "", row["objid"]): row
            for row in app_rows if row.get("objid")
        }

        for row in net_rows:
            uid = row.get("objid")
            dom = row.get("domainid") or ""
            if uid:
                self.net_by_scoped_uid[(dom, uid)] = row
        for row in port_rows:
            if row.get("ownerid"):
                self.ports_by_owner[(row.get("domainid") or "", row["ownerid"])].append(row)
        for row in gateway_views:
            if row.get("originalobjid"):
                self.gateway_views_by_owner[(row.get("domainid") or "", row["originalobjid"])].append(row)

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
        alias_rows = defaultdict(list)
        for row in list(self.by_scoped_uid.values()):
            uid = row["objid"]
            dom = row.get("domainid") or ""
            self.by_uid[uid].append(row)
            alias = _source_uid(row)
            if alias and alias != uid:
                alias_rows[(dom, alias)].append(row)
            tbl = (row.get("cpmitable") or "").strip().lower()
            if tbl in _PRIMARY_OBJECT_TABLES and (row.get("cpmitype") or "").strip():
                self.primary_rows.append(row)
        self.ambiguous_aliases = set()
        for (dom, alias), candidates in alias_rows.items():
            # Exact object IDs take precedence. Do not choose a conflicting alias.
            if (dom, alias) in self.by_scoped_uid:
                continue
            if len(candidates) == 1:
                self.by_scoped_uid[(dom, alias)] = candidates[0]
                self.by_uid[alias].append(candidates[0])
            else:
                self.ambiguous_aliases.add((dom, alias))

    def lookup(self, uid: str, domain_id: str | None = None) -> dict[str, Any] | None:
        uid = _uid(uid) or ""
        if domain_id:
            if (domain_id, uid) in self.ambiguous_aliases:
                return None
            row = self.by_scoped_uid.get((domain_id, uid))
            if row is not None:
                return row
        # Only known global and Check Point data domains can supply shared
        # candidates. A unique match in an arbitrary domain is insufficient.
        candidates = [
            row for row in self.by_uid.get(uid, ())
            if _BUILTIN_DOMAIN_PRIORITY.get(row.get("domainid") or "", 99) in (1, 2, 3)
        ]
        return candidates[0] if len(candidates) == 1 else None

    def application_type(self, row: dict[str, Any]) -> str | None:
        key = (row.get("domainid") or "", row.get("objid"))
        if key not in self.app_by_scoped_uid:
            return None
        # A service must remain a service even if another index also lists it.
        section = (row.get("cpmitable") or "").strip().lower()
        if section and section != "appfw_objects":
            return None
        source_class = (row.get("cpmitype") or "").strip().lower()
        return {
            "appfw_application": "application",
            "appfw_site": "application-site",
            "appfw_category": "application-site-category",
            "app_fw_category": "application-site-category",
            "appfw_application_group": "application-site-group",
        }.get(source_class, "application")

    def resolve_ref(
        self,
        uid: str,
        domain_id: str | None = None,
        *,
        name_hint: str | None = None,
    ) -> dict[str, Any]:
        uid_norm = _uid(uid) or str(uid).strip().lower()
        if uid_norm == "97aeb369-9aea-11d5-bd16-0090272ccb30":
            return {"uid": uid_norm, "name": "Any", "type": "CpmiAnyObject"}
        if uid_norm == "97aeb368-9aea-11d5-bd16-0090272ccb30":
            return {"uid": uid_norm, "name": "Original", "type": "Original"}
        row = self.lookup(uid_norm, domain_id)
        if row is None:
            return {"uid": uid_norm, "name": name_hint or uid_norm, "type": "unknown"}
        result = {
            "uid": _source_uid(row) or uid_norm,
            "name": row.get("name") or name_hint or uid_norm,
            "type": self.application_type(row) or _normalize_api_type(row.get("cpmitype"), row.get("cpmitable")),
        }
        if domain_id and row.get("domainid") != domain_id:
            result["domain"] = self.domain_meta(row.get("domainid"))
        return result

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
    parsed_fw = _safe_fwset(row.get("fwset"))
    fw = parsed_fw or {}
    net = index.net_by_scoped_uid.get((dom_id or "", uid)) or {}

    obj: dict[str, Any] = {
        "uid": _source_uid(row) or uid,
        "name": row.get("name") or fw.get("name") or uid,
        "type": api_type,
    }
    if parsed_fw is None:
        obj["backup-fwset-status"] = "unparsed"
    dom_meta = index.domain_meta(dom_id)
    if dom_meta:
        obj["domain"] = dom_meta
    if fw.get("comments"):
        obj["comments"] = sanitize_raw_text(str(fw["comments"]))
    if fw.get("color"):
        obj["color"] = str(fw["color"])

    # Explicit flags only: the presence of gateway/NAT structures is not activation.
    if tbl == "network_objects":
        nat_flag = _fwset_flag(fw.get("add_adtr_rule"))
        nat = fw.get("nat") if isinstance(fw.get("nat"), dict) else fw.get("NAT")
        if nat_flag is not None:
            obj["backup-object-nat-enabled"] = nat_flag
        if nat_flag is True and isinstance(nat, dict):
            settings: dict[str, Any] = {"auto-rule": True}
            method = _fwset_scalar(nat.get("netobj_adtr_method"))
            if method and method.lower() in {"hide", "static"}:
                settings["method"] = method.lower()
            for field, target, version in (("valid_ipaddr", "ipv4-address", 4),
                                           ("valid_ipaddr6", "ipv6-address", 6)):
                value = nat.get(field)
                if isinstance(value, str):
                    try:
                        address = ipaddress.ip_address(value)
                    except ValueError:
                        continue
                    if address.version == version and not address.is_unspecified:
                        settings[target] = value
            obj["nat-settings"] = settings
            targets = _extract_fwset_refs(nat.get("the_firewalling_obj"))
            if targets:
                obj["backup-nat-targets"] = [
                    index.resolve_ref(ref["uid"], dom_id, name_hint=ref["name"])
                    for ref in targets if ref["uid"]
                ]
        if isinstance(nat, dict) and (nat_flag is not False or _fwset_flag(nat.get("generate_nat_rules")) is True):
            source_nat = {}
            for field in ("generate_nat_rules", "communicate_with_server_behind_nat", "netobj_adtr_method"):
                value = _fwset_scalar(nat.get(field))
                if value is not None:
                    source_nat[field] = value
            if source_nat:
                obj["backup-nat-source-fields"] = source_nat
            generate = _fwset_flag(nat.get("generate_nat_rules"))
            if generate is not None:
                obj["backup-generate-nat-rules"] = generate
                if nat_flag is not None and generate != nat_flag:
                    obj["backup-nat-flag-evidence"] = "stored-flags-differ-semantics-unverified"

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
        for key, target in (("ipaddr_first6", "ipv6-address-first"), ("ipaddr_last6", "ipv6-address-last")):
            if isinstance(fw.get(key), str) and fw[key]:
                obj[target] = fw[key]
    elif api_type == "dns-domain":
        fqdn = fw.get("fully_qualified_domain_name")
        flag = _fwset_flag(fqdn)
        if flag is not None:
            obj["backup-fully-qualified-domain-name"] = flag
            name = obj["name"]
            if isinstance(name, str) and re.fullmatch(r"\.?[A-Za-z0-9_*-]+(?:\.[A-Za-z0-9_*-]+)+\.?", name):
                obj["domain-name"] = name
                obj["fqdn"] = name
        elif isinstance(fqdn, str) and fqdn:
            obj["domain-name"] = fqdn
            obj["fqdn"] = fqdn
        if ct == "hostname":
            obj["backup-source-class"] = "hostname"
            host_val = _fwset_scalar(fw.get("host"))
            if host_val:
                obj["domain-name"] = host_val
                obj["fqdn"] = host_val
    elif api_type == "dynamic-object" and ct == "dynamic_net_obj":
        obj["backup-source-class"] = "dynamic_net_obj"
    elif api_type == "user":
        obj["backup-source-class"] = ct
        if tbl == "ad_users":
            obj["backup-identity-source"] = "active-directory"
        for field, target in (
            ("display_name", "display-name"),
            ("sam_account_name", "username"),
            ("email", "email"),
            ("department", "department"),
            ("company", "company"),
            ("division", "division"),
            ("branch", "branch"),
            ("dn", "distinguished-name"),
        ):
            val = fw.get(field)
            if isinstance(val, str) and val.strip():
                obj[target] = sanitize_raw_text(val.strip()[:256])
        if isinstance(fw.get("ldap_groupname"), str) and fw["ldap_groupname"].strip():
            obj["backup-ldap-group"] = sanitize_raw_text(fw["ldap_groupname"].strip()[:256])
    elif api_type == "user-group":
        obj["backup-source-class"] = ct
        if tbl == "ad_groups":
            obj["backup-identity-source"] = "active-directory"
            # An AD group identity does not establish directory membership.
            obj["backup-membership-status"] = "Directory membership unverified"
        for field, target in (
            ("display_name", "display-name"),
            ("group_name", "group-name"),
            ("email", "email"),
            ("branch", "branch"),
            ("dn", "distinguished-name"),
        ):
            val = fw.get(field)
            if isinstance(val, str) and val.strip():
                obj[target] = sanitize_raw_text(val.strip()[:256])
        if isinstance(fw.get("ldap_groupname"), str) and fw["ldap_groupname"].strip():
            obj["backup-ldap-group"] = sanitize_raw_text(fw["ldap_groupname"].strip()[:256])
    elif api_type == "permission-profile":
        obj["backup-source-class"] = ct
        obj["backup-profile-semantics"] = "candidate-identity-only"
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
        else:
            ranges = []
            for port in index.ports_by_owner.get((dom_id or "", uid), ()):
                start, end = port.get("startport"), port.get("endport")
                if (isinstance(start, str) and isinstance(end, str) and start.isdigit()
                        and end.isdigit() and 0 <= int(start) <= int(end) <= 65535):
                    ranges.append(start if start == end else f"{start}-{end}")
            if ranges:
                obj["port"] = ",".join(ranges)
        if fw.get("src_port") is not None:
            obj["source-port"] = str(fw["src_port"])
        if isinstance(fw.get("timeout"), str) and fw["timeout"].isdigit():
            obj["session-timeout"] = int(fw["timeout"])
        for field in ("use_default_session_timeout", "include_in_any", "enable_aggressive_aging", "sync_on_cluster"):
            flag = _fwset_flag(fw.get(field))
            if flag is not None:
                obj["backup-" + field.replace("_", "-")] = flag
        if (timeout := _number(fw.get("aggressive_aging_timeout"))) is not None:
            obj["backup-aggressive-aging-timeout"] = timeout
    elif api_type in ("time", "scheduled-event"):
        recurrence = {}
        for field in ("days_specification", "day_of_week", "month", "day_of_month"):
            value = fw.get(field)
            if isinstance(value, dict):
                value = value.get("_items")
            values = value if isinstance(value, list) else [value]
            scalars = [scalar for item in values if (scalar := _fwset_scalar(item)) is not None]
            if scalars:
                recurrence[field] = scalars if isinstance(value, list) else scalars[0]
        if recurrence:
            obj["backup-schedule-recurrence"] = recurrence
        for field in ("start_time", "end_time"):
            if (value := _number(fw.get(field))) is not None:
                obj["backup-" + field.replace("_", "-")] = value
        # Extract explicit daily active hour/minute windows (time1..time3).
        daily_windows: list[dict[str, str]] = []
        for idx in (1, 2, 3):
            if _fwset_flag(fw.get(f"time{idx}_active")) is not True:
                continue
            fh = _number(fw.get(f"from_hour{idx}"))
            fm = _number(fw.get(f"from_minute{idx}"))
            th = _number(fw.get(f"to_hour{idx}"))
            tm = _number(fw.get(f"to_minute{idx}"))
            if None not in (fh, fm, th, tm) and 0 <= fh <= 23 and 0 <= fm <= 59 and 0 <= th <= 23 and 0 <= tm <= 59:
                daily_windows.append({"from": f"{fh:02d}:{fm:02d}", "to": f"{th:02d}:{tm:02d}"})
        if daily_windows:
            obj["hours-ranges"] = [
                {"index": i + 1, "from": w["from"], "to": w["to"], "enabled": True}
                for i, w in enumerate(daily_windows)
            ]
        # Preserve original source class for scheduled-event variants.
        if ct in ("scheduled_event", "scheduled-event"):
            obj["backup-source-class"] = ct
        # The native time period may contain zero/default or epoch-like values.
        # Keep the stored integers without assuming units, timezone or activation.
        periods = fw.get("time_period")
        if isinstance(periods, dict):
            periods = [periods]
        if isinstance(periods, list):
            stored = []
            for period in periods:
                if not isinstance(period, dict):
                    continue
                values = {field: value for field in ("start_time", "end_time")
                          if (value := _number(period.get(field))) is not None}
                if values:
                    stored.append(values)
            if stored:
                obj["backup-time-periods"] = stored
                obj["backup-time-encoding"] = "unverified"
    elif api_type in ("service-icmp", "service-icmp6"):
        obj["protocol"] = "icmp" if api_type == "service-icmp" else "icmp6"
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
        if ct in ("gtp", "gtp_mm_v0", "gtp_mm_v1", "gtp_v0", "gtp_v1", "gtp_v2"):
            obj["backup-source-class"] = ct
        if (proto_type := _fwset_scalar(fw.get("proto_type"))) is not None:
            obj["backup-proto-type"] = proto_type
    elif api_type in ("simple-gateway", "simple-cluster", "interoperable-device"):
        ip4 = fw.get("ipaddr") or fw.get("mgmt_ip") or net.get("ipaddr")
        if isinstance(ip4, str) and ip4:
            obj["ipv4-address"] = ip4
            obj["address"] = ip4
        views = index.gateway_views_by_owner.get((dom_id or "", uid), ())
        if len(views) == 1:
            view = views[0]
            if view.get("versionname"):
                obj["software-version"] = view["versionname"]
            if view.get("osname"):
                obj["operating-system"] = view["osname"]
            if view.get("versionname") or view.get("osname"):
                obj["version-source"] = "native-backup-gateway-view"
        for field in ("cp_products_installed", "management"):
            flag = _fwset_flag(fw.get(field))
            if flag is not None:
                obj["backup-" + field.replace("_", "-")] = flag
        if isinstance(fw.get("os_info"), dict):
            info = {field: value for field in ("osname", "osvermajor", "osverminor")
                    if (value := _fwset_scalar(fw["os_info"].get(field))) is not None}
            if info:
                obj["backup-os-info"] = info
        blade_flags = {}
        for field in (
            "IPSec_cluster_nat", "cluster_anti_spoofing", "appfw_session_suppression",
            "appfw_referrer_inspect_on", "hit_count_appi_enable", "misp_apply_to_vpn",
            "support_ike_v2", "zero_phishing_blade", "firewall", "floodgate",
            "vs_enable_ipv6", "perform_cluster_fold", "VPN_allow_relay",
            "hide_internal_interfaces",
        ):
            flag = _fwset_flag(fw.get(field))
            if flag is not None:
                blade_flags[field.lower().replace("_", "-")] = flag
        if blade_flags:
            obj["backup-blade-flags"] = blade_flags
        interfaces = fw.get("interfaces")
        if isinstance(interfaces, (dict, list)):
            mapped_interfaces = []
            for interface in _fwset_entries(interfaces):
                name = interface.get("name") or interface.get("officialname") or interface.get("interface_name")
                if not isinstance(name, str) or not name:
                    continue
                item = {"name": name}
                for key, target in (("ipaddr", "ipv4-address"), ("netmask", "ipv4-network-mask"),
                                    ("ipaddr6", "ipv6-address")):
                    if isinstance(interface.get(key), str) and interface[key]:
                        item[target] = interface[key]
                if (prefix := _prefix_len_v6(interface.get("netmask6"))) is not None:
                    item["ipv6-mask-length"] = prefix
                if (prefix := _prefix_len_v4(interface.get("netmask"))) is not None:
                    item["ipv4-mask-length"] = prefix
                topology = _fwset_scalar(interface.get("topology"))
                if topology and topology.lower() in {"internal", "external"}:
                    item["topology"] = topology.lower()
                if (mtu := _number(interface.get("mtu"))) is not None and 0 < mtu <= 65535:
                    item["backup-mtu"] = mtu
                zone = _extract_fwset_refs(interface.get("security_zone"))
                if len(zone) == 1 and zone[0]["uid"]:
                    item["security-zone"] = index.resolve_ref(zone[0]["uid"], dom_id, name_hint=zone[0]["name"])
                anti_spoofing = {"t": True, "f": False, "true": True, "false": False}.get(
                    str(interface.get("antispoof") or "").lower()
                )
                if anti_spoofing is not None:
                    item["anti-spoofing"] = anti_spoofing
                # Keep only explicit native topology fields; do not derive VLAN,
                # bond or security-zone membership from interface names.
                settings = {}
                for field in ("parentinterfacename", "interface_type", "linkduplex", "linkspeed", "state"):
                    if (value := _fwset_scalar(interface.get(field))) is not None:
                        settings[field] = value
                for field in ("clusterinterface", "monitoredbycluster", "primaryvip", "vpntrusted"):
                    if (flag := _fwset_flag(interface.get(field))) is not None:
                        settings[field] = flag
                # Explicit fields in the scoped object's own interface branch.
                if (vlan := _number(interface.get("vlan_id"))) is not None and 0 <= vlan <= 4094:
                    settings["vlan_id"] = vlan
                mac = interface.get("macaddress")
                if isinstance(mac, str) and re.fullmatch(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", mac):
                    settings["macaddress"] = mac
                trusted = _fwset_flag(interface.get("vpn_trusted"))
                if trusted is not None:
                    settings["vpn_trusted"] = trusted
                if settings:
                    item["backup-interface-settings"] = settings
                mapped_interfaces.append(item)
            if mapped_interfaces:
                obj["interfaces"] = mapped_interfaces
        if api_type == "simple-cluster":
            members = _extract_fwset_refs(fw.get("cluster_members") or fw.get("_items"))
            if members:
                obj["members"] = [
                    index.resolve_ref(ref["uid"], dom_id, name_hint=ref["name"])
                    for ref in members if ref["uid"]
                ]
    elif api_type == "access-role":
        for field, output in (("locations", "networks"), ("users", "users"), ("machines", "machines")):
            selection = fw.get(field)
            if not isinstance(selection, dict):
                continue
            if isinstance(selection.get("restrict_to"), str):
                obj[f"backup-{field}-selection"] = selection["restrict_to"]
            refs = _extract_fwset_refs(selection.get("specific_identity_entities"))
            for ref in refs:
                if not ref["uid"]:
                    continue
                resolved = index.resolve_ref(ref["uid"], dom_id, name_hint=ref["name"])
                if field == "users" and ref["table"] == "ad_groups":
                    obj.setdefault("groups", []).append(resolved)
                elif field == "users" and ref["table"] != "ad_users":
                    obj.setdefault("backup-user-selectors", []).append({**resolved, "source-table": ref["table"]})
                else:
                    obj.setdefault(output, []).append(resolved)
        clients = _extract_fwset_refs(fw.get("allowed_clients"))
        for ref in clients:
            if ref["uid"]:
                obj.setdefault("remote-access-client-selectors", []).append(
                    index.resolve_ref(ref["uid"], dom_id, name_hint=ref["name"])
                )
    elif api_type == "vpn-community":
        # Internal community types do not establish the VPN topology.
        obj["backup-community-type"] = ct
        if ct == "intranet_community" and isinstance(fw.get("topology"), str):
            topology = fw["topology"].strip().lower()
            if topology in {"meshed", "star"}:
                obj["community-type"] = topology
        for fields, target in (
            (("gateways", "participant_gateways"), "participating-gateways"),
            (("center_gateways",), "center"),
            (("satellite_gateways",), "satellites"),
        ):
            raw_members = next((fw.get(f) for f in fields if fw.get(f) is not None), None)
            refs = _extract_fwset_refs(raw_members)
            if refs:
                obj[target] = [index.resolve_ref(ref["uid"], dom_id, name_hint=ref["name"])
                               for ref in refs if ref["uid"]]
        crypto = fw.get("cryptography")
        if isinstance(crypto, dict):
            method = _fwset_scalar(crypto.get("cryptography_type_support"))
            if method:
                obj["encryption-method"] = method
            profile = _fwset_scalar(crypto.get("cryptography_profile"))
            if profile:
                obj["backup-cryptography-profile"] = profile
        for field in ("meshed_in_center", "routing_mode", "route_through_center", "topology"):
            value = fw.get(field)
            if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", value):
                obj["backup-" + field.replace("_", "-")] = value
        for field in (
            "disable_NAT", "enable_MEP", "support_wire_mode", "support_wire_mode_routing",
            "allow_all_encrypted_traffic", "route_ret_packets", "automatic_RIM", "cgnat_enabled",
        ):
            flag = _fwset_flag(fw.get(field))
            if flag is not None:
                obj["backup-" + field.lower().replace("_", "-")] = flag
        domain_refs = _extract_fwset_refs(fw.get("participants_domains"))
        if domain_refs:
            obj["backup-participant-domains"] = [
                index.resolve_ref(ref["uid"], dom_id, name_hint=ref["name"])
                for ref in domain_refs if ref["uid"]
            ]
        for key, target, fields in (
            ("ike_p1", "ike_properties", ("ike_p1_rekey_time", "ike_p1_enc_alg", "ike_p1_hash_alg",
                                         "ike_p1_dh_grp", "ike_p1_use_standard_proposal")),
            ("ike_p2", "ipsec_properties", ("ike_p2_rekey_time", "ike_p2_enc_alg", "ike_p2_hash_alg",
                                          "ike_p2_pfs_dh_grp", "ike_p2_use_pfs", "ike_p2_rekey_kbytes")),
        ):
            properties = fw.get(key)
            if isinstance(properties, dict):
                safe = {field: properties[field] for field in fields
                        if isinstance(properties.get(field), (str, int, bool))}
                for field in fields:
                    refs = _extract_fwset_refs(properties.get(field))
                    if len(refs) == 1 and refs[0]["uid"]:
                        safe[field] = index.resolve_ref(refs[0]["uid"], dom_id, name_hint=refs[0]["name"])
                if safe:
                    obj[target] = safe

    if ct == "tcp_subservice" and api_type == "service-tcp":
        obj["backup-source-class"] = ct
        if (svc_type := _fwset_scalar(fw.get("svc_type"))) is not None:
            obj["backup-service-type"] = svc_type
    return command, obj


def _build_eli_tree(
    elis: list[dict[str, Any]],
    sections_by_id: dict[str, dict[str, Any]],
    rules_by_id: dict[str, dict[str, Any]],
    section_type: str,
    build_rule_fn,
    *,
    diagnostics: dict[str, int] | None = None,
    candidate_order: bool = False,
) -> list[dict[str, Any]]:
    """Reconstruct parent links; lexical sibling order remains candidate evidence."""
    by_parent_eli: dict[str | None, list[dict[str, Any]]] = defaultdict(list)
    id_counts = Counter(eli.get("objid") for eli in elis if eli.get("objid"))
    by_id = {eli["objid"]: eli for eli in elis if id_counts.get(eli.get("objid")) == 1}

    def count(reason):
        if diagnostics is not None:
            diagnostics[reason] = diagnostics.get(reason, 0) + 1

    for eli in elis:
        if not eli.get("objid") or id_counts[eli["objid"]] != 1:
            count("duplicate_or_missing_placement_id")
            continue
        parent = eli.get("parenteli")
        if parent and parent not in by_id:
            count("orphan_parent")
            continue
        if parent:
            parent_entity = by_id[parent].get("entity")
            if eli.get("parententity") and eli["parententity"] != parent_entity:
                count("parent_entity_mismatch")
                continue
        elif eli.get("parententity") and eli.get("owner") and eli["parententity"] != eli["owner"]:
            count("root_entity_mismatch")
            continue
        by_parent_eli[parent].append(eli)

    ordered_parents = set()
    for parent, bucket in by_parent_eli.items():
        positions = set()
        for item in bucket:
            position = item.get("position_")
            if not position:
                count("missing_position")
            elif position in positions:
                count("duplicate_position")
            else:
                positions.add(position)
        # Never infer an order for an incomplete or ambiguous sibling group.
        if candidate_order:
            if len(positions) == len(bucket) and all(isinstance(p, str) for p in positions):
                bucket.sort(key=lambda item: item["position_"])
                ordered_parents.add(parent)
                count("candidate_lexical_sibling_groups")
            else:
                count("candidate_order_withheld_groups")

    rule_counter = 0

    visited: set[str] = set()

    def walk(parent_eli_id: str | None, depth: int = 0) -> list[dict[str, Any]]:
        nonlocal rule_counter
        if depth > 64:
            count("placement_depth_limit")
            return []
        entries: list[dict[str, Any]] = []
        for eli in by_parent_eli.get(parent_eli_id, ()):
            placement_id = eli.get("objid")
            if not placement_id or placement_id in visited:
                continue
            visited.add(placement_id)
            etype = (eli.get("entitytype") or "").upper()
            if etype in {"PLACE_HOLDER", "PLACEHOLDER"}:
                count("placeholder_placement")
                continue
            entity_id = eli.get("entity")
            if not entity_id:
                count("missing_entity")
                continue
            if entity_id in sections_by_id and entity_id in rules_by_id:
                count("ambiguous_entity")
                continue
            if (etype == "RULE" and entity_id in sections_by_id) or (etype == "SECTION" and entity_id in rules_by_id):
                count("entity_type_mismatch")
                continue
            placement_evidence = {
                "backup-placement-uid": placement_id,
                "backup-owner-uid": eli.get("owner"),
                "backup-parent-placement-uid": eli.get("parenteli"),
                "backup-parent-entity-uid": eli.get("parententity"),
            }
            if candidate_order:
                placement_evidence["backup-candidate-order"] = (
                    "lexical-position" if parent_eli_id in ordered_parents else "source-row-fallback"
                )
            for field, key in (("policypackageid", "backup-placement-package-uid"),
                               ("overriddeneliid", "backup-overridden-placement-uid")):
                if uid := _uid(eli.get(field)):
                    placement_evidence[key] = uid
            for field, key in (("overrideenabled", "backup-placement-override-enabled"),
                               ("shared", "backup-placement-shared")):
                if (flag := _flag(eli.get(field))) is not None:
                    placement_evidence[key] = flag
            if etype == "SECTION" or entity_id in sections_by_id:
                sec = sections_by_id.get(entity_id)
                if sec is None:
                    count("missing_section")
                    continue
                children = walk(placement_id, depth + 1)
                entries.append({"uid": entity_id, "name": sec.get("name"), "type": section_type,
                                "rulebase": children, **placement_evidence})
            else:
                rule_row = rules_by_id.get(entity_id)
                if rule_row is None:
                    count("missing_rule")
                    continue
                rule_counter += 1
                entries.append({**build_rule_fn(rule_row, eli, rule_counter), **placement_evidence})
        return entries

    tree = walk(None)
    unreachable = len(set(by_id) - visited)
    if diagnostics is not None and unreachable:
        diagnostics["unreachable_placement"] = diagnostics.get("unreachable_placement", 0) + unreachable
    return tree


def _scoped_rows(rows):
    return {(row.get("domainid"), row["objid"]): row for row in rows if row.get("objid")}


def _domain_rows(rows, domain):
    return {uid: row for (scope, uid), row in rows.items() if scope == domain}


def _flag(value):
    return True if value == "t" else False if value == "f" else None


def _number(value):
    return int(value) if isinstance(value, str) and value.isdecimal() else None


def _rule_number(value):
    number = _number(value)
    return number if number and number > 0 else None


def _backup_scalar_fields(row, fields):
    """Keep bounded source flags and numeric codes without interpreting their semantics."""
    return {field: value if value in {"t", "f"} or re.fullmatch(r"\.?[0-9]{1,12}(?:\.[0-9]{1,12}){0,7}", value)
            else "[UNREPORTED]" for field in fields if isinstance(value := row.get(field), str) and value}


def _rule_source_fields(row):
    fields = _backup_scalar_fields(row, ("useaccounting", "uselogperconnection", "uselogpersession",
                                        "enablefirewallsession", "alerttype", "vpnmode", "datatypedirection",
                                        "numhierarchical", "frequencyunit"))
    for field in ("frequency", "frequencyunittype", "matchcriteria"):
        value = row.get(field)
        if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", value):
            fields[field] = value
    return fields


def _policy_placement_coverage(active, responses, elis_by_owner, package_scopes, nat_relations, diagnostics, index):
    """Account for candidate identities and placements without assigning unplaced rules to layers."""
    families = {
        "show-access-rulebase": ("access", "accessctrlrule_data"),
        "show-nat-rulebase": ("nat", "natrule_data"),
        "show-threat-rulebase": ("threat", "threatrule_data"),
        "show-threat-rule-exception-rulebase": ("threat-exception", "threatexceptionrule_data"),
        "show-https-rulebase": ("https", "tlsrule_data"),
        "backup/implied-rulebase": ("implied", "impliedrule_data"),
        "backup/mobile-applications-rulebase": ("mobile-applications", "mobileapplicationsrule_data"),
        "backup/mobile-profile-rulebase": ("mobile-profile", "mobileprofilerule_data"),
    }
    identities = {}
    for family, table in families.values():
        by_domain = defaultdict(set)
        for row in active.get(table, ()):
            if row.get("objid"):
                by_domain[row.get("domainid")].add(row["objid"])
        identities[family] = by_domain

    families_by_identity = defaultdict(set)
    for family, domains in identities.items():
        for domain, rules in domains.items():
            for uid in rules:
                families_by_identity[(domain, uid)].add(family)
    placed_by_domain = defaultdict(set)
    placement_counts = Counter()
    ambiguous_placements = Counter()
    for (domain, _owner), placements in elis_by_owner.items():
        for placement in placements:
            if (placement.get("entitytype") or "").upper() in {"PLACE_HOLDER", "PLACEHOLDER", "SECTION"}:
                continue
            uid = placement.get("entity")
            candidate_families = families_by_identity.get((domain, uid), ())
            if len(candidate_families) == 1:
                family = next(iter(candidate_families))
                placed_by_domain[(family, domain)].add(uid)
                placement_counts[(family, domain)] += 1
            elif len(candidate_families) > 1:
                ambiguous_placements[domain] += 1
    emitted_by_domain = defaultdict(set)
    emitted_placements_by_domain = defaultdict(set)
    known_scopes = set()
    for response in responses:
        family_info = families.get(response.get("command"))
        if not family_info:
            continue
        family, _ = family_info
        domain = response.get("domain_uid")
        owner = response.get("layer_uid") or response.get("data", {}).get("uid")
        known_scopes.add((domain, owner))
        rules = identities[family].get(domain, set())
        placements = elis_by_owner.get((domain, owner), ())
        placed = {p.get("entity") for p in placements if p.get("entity") in rules
                  and (p.get("entitytype") or "").upper() not in {"PLACE_HOLDER", "PLACEHOLDER", "SECTION"}}
        emitted, emitted_placements, emitted_scope_placements = set(), set(), set()
        pending = list(response.get("data", {}).get("rulebase", ()))
        while pending:
            node = pending.pop()
            if not isinstance(node, dict):
                continue
            children = node.get("rulebase")
            if isinstance(children, list):
                pending.extend(children)
            elif node.get("uid") in rules:
                emitted.add(node["uid"])
                placement_id = node.get("backup-placement-uid")
                if placement_id and len(families_by_identity[(domain, node["uid"])]) == 1:
                    emitted_placements_by_domain[(family, domain)].add((owner, placement_id))
                    emitted_scope_placements.add(placement_id)
            if node.get("backup-placement-uid"):
                emitted_placements.add(node["backup-placement-uid"])
        emitted_by_domain[(family, domain)].update(emitted)
        diagnostics.append({
            "type": "backup-policy-scope-coverage", "name": family, "domainid": domain,
            "owner_uid": owner, "package_uids": list(package_scopes.get((domain, owner), ())),
            "counts": {"placements": len(placements), "placed": len(placed), "emitted": len(emitted),
                       "emitted_rule_placements": len(emitted_scope_placements),
                       "placed_not_emitted": len(placed - emitted),
                       "unresolved_placements": sum(p.get("objid") not in emitted_placements for p in placements)},
            "semantics": "candidate-identity-matches",
        })

    for family, domains in identities.items():
        for domain, rules in domains.items():
            placed = placed_by_domain[(family, domain)]
            emitted = emitted_by_domain[(family, domain)]
            diagnostics.append({
                "type": "backup-policy-domain-coverage", "name": family, "domainid": domain,
                "counts": {"rule_identities": len(rules), "rule_placements": placement_counts[(family, domain)],
                           "emitted_rule_placements": len(emitted_placements_by_domain[(family, domain)]),
                           "unemitted_rule_placements": (
                               placement_counts[(family, domain)] - len(emitted_placements_by_domain[(family, domain)])
                           ),
                           "placed": len(placed), "emitted": len(emitted), "unplaced": len(rules - placed),
                           "placed_not_emitted": len(placed - emitted)},
                "semantics": "candidate-identity-matches",
            })

    # Preserve useful source fields for rules that cannot be placed in a
    # reconstructed rulebase. Never assign an inferred package or rule order.
    missing = {
        (family, domain, uid)
        for family in ("access", "nat")
        for domain, rules in identities[family].items()
        for uid in rules - emitted_by_domain[(family, domain)]
    }
    if missing:
        placements = defaultdict(list)
        for (domain, owner), rows in elis_by_owner.items():
            for row in rows:
                for family in ("access", "nat"):
                    key = (family, domain, row.get("entity"))
                    if key in missing and (row.get("entitytype") or "").upper() == "RULE":
                        placements[key].append((owner, row))
        emitted_candidates = reference_count = 0
        for family, table in (("access", "accessctrlrule_data"), ("nat", "natrule_data")):
            for row in active.get(table, ()):
                domain, uid = row.get("domainid"), row.get("objid")
                key = (family, domain, uid)
                if key not in missing:
                    continue
                if emitted_candidates >= MAX_UNMATCHED_NAT_OWNERS:
                    continue
                selectors = ({field: row.get(field) for field in
                              ("srcs", "dsts", "svcs", "applications", "datatypes", "vpn",
                               "timeobjects", "installontargets")}
                             if family == "access" else nat_relations.get((domain, uid), {}))
                references = {}
                for field, values in selectors.items():
                    if not isinstance(values, list):
                        continue
                    refs = []
                    for value in values:
                        if not (target := _uid(value)):
                            continue
                        reference_count += 1
                        if reference_count > MAX_SECURITY_REFERENCE_OCCURRENCES:
                            raise CollectionError("Check Point unplaced rule references exceed the record limit.")
                        refs.append(index.resolve_ref(target, domain))
                    references[field] = refs
                source_fields = _backup_scalar_fields(row, ("num", "src_negated", "dst_negated", "svc_negated",
                    "app_negated", "datatypes_negated", "autogenerated", "ruleblocknumber"))
                for field in ("ruleactionsetting_action", "track", "inlinelayer"):
                    if target := _uid(row.get(field)):
                        references[field] = [index.resolve_ref(target, domain)]
                if family == "nat":
                    method = row.get("natmethod")
                    if isinstance(method, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", method):
                        source_fields["natmethod"] = method
                evidence = placements.get(key, ())
                diagnostics.append({
                    "type": "backup-unemitted-policy-rule", "name": row.get("name") or uid,
                    "uid": uid, "domainid": domain, "source_table": table,
                    "reason": "placement-not-emitted" if evidence else "no-identified-rule-placement",
                    "source_fields": source_fields, "reference_candidates": references,
                    "placement_candidates": [
                        {"owner": owner, "placement_uid": p.get("objid"),
                         "position": p.get("position_"), "enabled": _flag(p.get("enabled"))}
                        for owner, p in evidence[:64]
                    ],
                    "placement_count": len(evidence), "semantics": "unplaced-source-candidate",
                })
                emitted_candidates += 1
        if len(missing) > emitted_candidates:
            diagnostics.append({"type": "backup-unemitted-policy-rule-overflow", "name": "Unemitted rules",
                                "count": len(missing) - emitted_candidates})
    for domain, count in ambiguous_placements.items():
        diagnostics.append({"type": "backup-policy-ambiguous-placement", "name": "rulebaseentitylocalinstance_data",
                            "domainid": domain, "count": count, "semantics": "ambiguous-rule-family"})

    owner_tables: dict[tuple[str | None, str], list[str]] = defaultdict(list)
    for table_name, table_rows in active.items():
        if not isinstance(table_rows, list) or not table_name.endswith("_data"):
            continue
        for row in table_rows:
            if not isinstance(row, dict):
                continue
            uid = row.get("objid")
            if uid:
                key = (row.get("domainid"), uid)
                if table_name not in owner_tables[key]:
                    owner_tables[key].append(table_name)

    unknown_scopes = [(key, placements) for key, placements in elis_by_owner.items() if key not in known_scopes]
    for (domain, owner), placements in unknown_scopes[:MAX_UNMATCHED_NAT_OWNERS]:
        entity_types = sorted({str(p.get("entitytype")) for p in placements if p.get("entitytype")})
        sample_entity = next((p.get("entity") for p in placements if p.get("entity")), None)
        resolved_families = sorted({
            fam for p in placements if p.get("entity")
            for fam in families_by_identity.get((domain, p["entity"]), ())
        })
        matched_tables = owner_tables.get((domain, owner), [])
        diagnostics.append({
            "type": "backup-policy-unresolved-owner",
            "name": "rulebaseentitylocalinstance_data",
            "domainid": domain,
            "owner_uid": owner,
            "count": len(placements),
            "entity_types": entity_types,
            "sample_entity_uid": sample_entity,
            "resolved_families": resolved_families,
            "owner_tables": matched_tables,
            "semantics": "unscoped-owner-table" if matched_tables else "missing-in-known-scopes",
        })
    if len(unknown_scopes) > MAX_UNMATCHED_NAT_OWNERS:
        diagnostics.append({"type": "backup-policy-unresolved-owner-overflow", "name": "rulebaseentitylocalinstance_data",
                            "count": len(unknown_scopes) - MAX_UNMATCHED_NAT_OWNERS})

    nat_rules = {(row.get("domainid"), row.get("objid")) for row in active.get("natrule_data", ())
                 if row.get("objid")}
    unmatched = [(key, fields) for key, fields in nat_relations.items() if key not in nat_rules]
    for (domain, owner), fields in unmatched[:MAX_UNMATCHED_NAT_OWNERS]:
        diagnostics.append({"type": "backup-nat-unmatched-owner", "name": "natrule_data", "domainid": domain,
                            "owner_uid": owner, "counts": {field: len(values) for field, values in fields.items()},
                            "semantics": "missing-in-scope"})
    if len(unmatched) > MAX_UNMATCHED_NAT_OWNERS:
        diagnostics.append({"type": "backup-nat-unmatched-owner-overflow", "name": "natrule_data",
                            "count": len(unmatched) - MAX_UNMATCHED_NAT_OWNERS})


def build_management_responses(
    active: dict[str, list[dict[str, Any]]], *, diagnostics: list[dict] | None = None,
) -> list[dict[str, Any]]:
    """Transform active revision-filtered CPM rows into checkpoint-export-v1 responses."""
    domains_by_id = {
        row["objid"]: row for row in active.get("domainbase_data", ()) if row.get("objid")
    }
    index = _ObjectIndex(
        active.get("dleobjectderef_data", []),
        active.get("dbindexnetworkobject_data", []),
        domains_by_id,
        active.get("port_data", []),
        active.get("gatewayview_data", []),
        active.get("dbindexappfwobject_data", []),
    )
    port_evidence, port_counts = service_port_evidence(active)
    normalized, normalized_counts = normalized_object_evidence(active)
    gateway_settings, gateway_counts = gateway_settings_evidence(active)
    if diagnostics is not None and gateway_counts:
        diagnostics.append({
            "type": "backup-gateway-settings-coverage", "name": "normalized-gateway-settings",
            "counts": dict(gateway_counts), "semantics": "scoped-source-candidates",
        })
    if diagnostics is not None and normalized_counts:
        diagnostics.append({
            "type": "backup-normalized-object-coverage", "name": "normalized-object-fields",
            "counts": dict(normalized_counts), "semantics": "scoped-source-candidates",
        })
    if diagnostics is not None and port_counts:
        diagnostics.append({
            "type": "backup-service-port-index-coverage", "name": "dbindexport_data",
            "counts": dict(port_counts), "semantics": "scoped-source-links-not-effective-ports",
        })
    if diagnostics is not None and "link_data" in active:
        counts = defaultdict(int)
        for link in active["link_data"]:
            domain = link.get("domainid")
            for field in ("sourceobjectid", "destinationobjectid"):
                uid = link.get(field)
                if uid and index.lookup(uid, domain):
                    status = "resolved"
                elif uid and index.by_uid.get(uid):
                    status = "cross_scope_or_ambiguous"
                else:
                    status = "missing"
                counts[f"{field}_{status}"] += 1
            if link.get("broken") == "t":
                counts["source_marked_broken"] += 1
        diagnostics.append({
            "type": "backup-reference-coverage", "name": "link_data",
            "counts": dict(counts), "semantics": "candidate-identity-matches",
        })

    responses: list[dict[str, Any]] = []
    # Assignment rows establish candidate relationships only. Status/version
    # encodings and effective publication are not proven by these rows.
    domain_assignments = defaultdict(list)
    for row in active.get("globaldomainassignment_data", ()):
        assigned, global_domain = _uid(row.get("assigneddomain")), _uid(row.get("globaldomain"))
        if assigned not in domains_by_id or global_domain not in domains_by_id or assigned == global_domain:
            continue
        evidence = {"assigned-domain": assigned, "global-domain": global_domain,
                    "semantics": "candidate-assignment-not-effective-visibility"}
        for key in ("objid", "globaldomainversionid", "assignmentstatus", "globalobjects"):
            value = row.get(key)
            if _uid(value) or (isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,12}", value)):
                evidence[key] = value
        domain_assignments[assigned].append(evidence)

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
                        **({"backup-global-domain-assignments": domain_assignments[row["objid"]]}
                           if row["objid"] in domain_assignments else {}),
                    }
                    for row in domains_by_id.values()
                ]
            },
        })

    # 2. Typed objects from primary tables + any referenced objects
    by_command: dict[str, list[dict[str, Any]]] = defaultdict(list)
    emitted_keys: set[tuple[str, str]] = set()
    community_links = defaultdict(list)
    link_schemas = {row["objid"]: row for row in active.get("linkschema", ()) if row.get("objid")}
    community_ids = {(row.get("domainid"), row.get("objid")) for row in index.primary_rows
                     if row.get("cpmitable") == "communities"}
    for link in active.get("link_data", ()):
        key = (link.get("domainid"), link.get("sourceobjectid"))
        if key in community_ids:
            target = _uid(link.get("destinationobjectid"))
            schema = link_schemas.get(link.get("linkschemaid"), {})
            community_links[key].append({
                "target": index.resolve_ref(target, key[0]) if target else None,
                "schema-id": link.get("linkschemaid"), "field-path": link.get("fieldpath"),
                "schema-field-path": schema.get("sourcefieldspath"),
                "schema-source-class": schema.get("sourceobjectclassname"),
                "broken": _flag(link.get("broken")), "role": "unverified",
            })
    gateways = {}
    exchange_alias_candidates = defaultdict(list)
    for row in active.get("multiplekeyexchanges_data", ()):
        domain = row.get("domainid")
        for alias in {_uid(row.get("objid")), _uid(row.get("checkpointobjid"))} - {None}:
            exchange_alias_candidates[(domain, alias)].append(row)
    exchange_aliases = {key: rows[0] for key, rows in exchange_alias_candidates.items() if len(rows) == 1}
    proposal_index = build_exchange_index(active, index.resolve_ref)
    shared_domains = {domain for domain, rank in _BUILTIN_DOMAIN_PRIORITY.items() if rank in (1, 2, 3)}
    for row in index.primary_rows:
        built = _build_api_object(row, index)
        if built is None:
            continue
        cmd, obj = built
        if cmd == "show-vpn-communities":
            fw = _safe_fwset(row.get("fwset")) or {}
            proposals = community_exchange_evidence(
                fw, row.get("domainid"), proposal_index, shared_domains, _extract_fwset_refs, _fwset_flag,
            )
            if proposals:
                obj["backup-ike-proposal-evidence"] = proposals
        gateway_evidence = gateway_settings.get((row.get("domainid"), row.get("objid")))
        if gateway_evidence and cmd in {"show-gateways-and-servers", "show-simple-clusters", "show-interoperable-devices"}:
            evidence = dict(gateway_evidence)
            evidence["blade-candidates"] = [index.resolve_ref(uid, row.get("domainid"))
                                             for uid in evidence.pop("blade-uids")]
            obj["backup-gateway-settings-evidence"] = evidence
        normalized_fields = normalized.get((row.get("domainid"), row.get("objid")))
        if normalized_fields:
            evidence = dict(normalized_fields)
            members = evidence.pop("member-uids", None)
            if members:
                evidence["member-candidates"] = [index.resolve_ref(uid, row.get("domainid")) for uid in members]
            obj["backup-normalized-object-evidence"] = evidence
            allow_members = True
            if obj.get("type") == "group" and not obj.get("members"):
                fw = _safe_fwset(row.get("fwset")) or {}
                allow_members = not any(key in fw for key in ("members", "_items"))
            fill_missing_object_fields(obj, evidence, allow_members=allow_members)
        port_links = port_evidence.get((row.get("domainid"), row.get("objid")))
        if port_links:
            obj["backup-service-port-index-evidence"] = {
                "semantics": "scoped-source-links-not-effective-ports", "ranges": port_links,
            }
        if cmd in {"show-gateways-and-servers", "show-simple-clusters", "show-interoperable-devices"}:
            gateways[(row.get("domainid"), row.get("objid"))] = obj
        links = community_links.get((row.get("domainid"), row.get("objid")))
        if links:
            role_fields = {"gateways": "participating-gateways", "participatingGateways": "participating-gateways",
                           "centerGateways": "center", "satelliteGateways": "satellites"}
            for link in links:
                target_uid = _uid((link.get("target") or {}).get("uid"))
                exchange = exchange_aliases.get((row.get("domainid"), target_uid))
                if exchange and link.get("broken") is not True:
                    obj.setdefault("backup-key-exchange-links", []).append({
                        "uid": exchange["objid"], "field_path": link.get("field-path"),
                        "schema_field_path": link.get("schema-field-path"), "semantics": "scoped-source-link",
                    })
                field = role_fields.get(link["schema-field-path"])
                target = link["target"]
                if (field and link["broken"] is not True and target
                        and target.get("type") in {"simple-gateway", "simple-cluster", "interoperable-device"}):
                    values = obj.setdefault(field, [])
                    if not any(value.get("uid") == target.get("uid") for value in values):
                        values.append(target)
                    link["role"] = field
            obj["backup-community-links"] = links
        by_command[cmd].append(obj)
        emitted_keys.add((row.get("domainid") or "", row["objid"]))

    interface_counts = enrich_interface_settings(active, gateways, index.resolve_ref)
    if diagnostics is not None and interface_counts:
        diagnostics.append({
            "type": "backup-normalized-interface-coverage",
            "name": "normalized-interface-settings",
            "counts": interface_counts,
            "semantics": "scoped-candidate-links-revision-unverified",
        })

    # Index actions, layers, sections, rules, NAT fields
    actions_by_id = _scoped_rows(active.get("rulebaseaction_data", ()))
    if diagnostics is not None:
        reference_count = 0
        security_targets = defaultdict(list)
        for record in diagnostics:
            if record.get("type") == "backup-candidate-security-record" and record.get("uid"):
                security_targets[(record.get("domainid"), record.get("uid"), record.get("source_table"))].append(record)
        for record in diagnostics:
            if record.get("type") == "backup-candidate-route-record":
                owner = _uid(record.get("source_fields", {}).get("gatewayowner"))
                if owner:
                    record["gateway_candidate"] = index.resolve_ref(owner, record.get("domainid"))
                continue
            if record.get("type") != "backup-candidate-security-record":
                continue
            domain = record.get("domainid")
            references = {}
            for field, value in record.get("source_fields", {}).items():
                values = value if isinstance(value, list) else [value]
                refs = []
                for item in values:
                    uid = _uid(item)
                    if not uid:
                        continue
                    reference_count += 1
                    if reference_count > MAX_SECURITY_REFERENCE_OCCURRENCES:
                        raise CollectionError("Check Point security policy references exceed the record limit.")
                    action = actions_by_id.get((domain, uid)) if field in {"action", "ruleactionsetting_action"} else None
                    targets = (security_targets.get((domain, uid, "threatpreventionprofile_data"), ())
                               if field == "threatpreventionmainprofile" else ())
                    if len(targets) == 1:
                        refs.append({"uid": uid, "name": targets[0].get("name") or uid,
                                     "type": "threat-profile", "semantics": "scoped-candidate-link"})
                    else:
                        refs.append({"uid": uid, "name": action.get("displayname") or action.get("name") or uid,
                                     "type": "rulebase-action"} if action else index.resolve_ref(uid, domain))
                if refs:
                    references[field] = refs
            if references:
                record["reference_candidates"] = references
    tracks_by_id = _scoped_rows(active.get("track_data", ()))
    specific_targets = defaultdict(list)
    excluded_targets = defaultdict(list)
    for table, field, targets in (
        ("policy_specific_gateways_data", "specificgateways", specific_targets),
        ("policy_exclude_gateways_data", "excludegateways", excluded_targets),
    ):
        for row in active.get(table, ()):
            owner, target = _uid(row.get("owner_id")), _uid(row.get(field))
            if owner and target:
                targets[(row.get("domainid"), owner)].append(target)

    if diagnostics is not None:
        for table, fields in (
            ("globaldomainassignment_data", ("assigneddomain", "globaldomain", "globaldomainversionid",
                                             "globalobjects", "assignmentstatus")),
            ("natsharedsectioncontainer_data", ("natrangestaticsharedsection", "natnetworkstaticsharedsection",
                                                 "natrangehidesharedsection", "natnetworkhidesharedsection",
                                                 "natmachinehidesharedsection", "natmachinestaticsharedsection")),
            ("natsharedsection_data", ("name",)),
        ):
            for row in active.get(table, ()):
                source = {}
                for field in fields:
                    value = row.get(field)
                    if field == "name" and isinstance(value, str):
                        source[field] = sanitize_raw_text(value)
                    elif uid := _uid(value):
                        source[field] = uid
                    elif isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,12}", value):
                        source[field] = value
                diagnostics.append({
                    "type": "backup-candidate-management-relationship",
                    "name": table, "uid": row.get("objid"), "domainid": row.get("domainid"),
                    "source_fields": source, "semantics": "unverified",
                })

    containers_by_id = _scoped_rows(active.get("accesspolicycontainer_data", ()))
    access_policies_by_id = _scoped_rows(active.get("accesspolicy_data", ()))
    layers_by_id = _scoped_rows(active.get("accessctrlrulebase_data", ()))
    access_sections_by_id = _scoped_rows(active.get("accessctrlsection_data", ()))
    access_rules_by_id = _scoped_rows(active.get("accessctrlrule_data", ()))
    nat_policies_by_id = _scoped_rows(active.get("natpolicy_data", ()))
    nat_rulebases_by_id = _scoped_rows(active.get("natrulebase_data", ()))
    nat_sections_by_id = _scoped_rows(active.get("natsection_data", ()))
    nat_rules_by_id = _scoped_rows(active.get("natrule_data", ()))
    threat_layers = _scoped_rows(active.get("threatrulebase_data", ()))
    threat_sections = _scoped_rows(active.get("threatrulebasesection_data", ()))
    threat_rules = _scoped_rows(active.get("threatrule_data", ()))
    threat_profiles = _scoped_rows(active.get("threatpreventionprofile_data", ()))
    exception_layers = _scoped_rows(active.get("threatexceptionrulebase_data", ()))
    # Match the explicit threatrule.exceptions reference to a selected
    # exception rulebase identity, not to exception groups or names.
    exception_layer_matches = defaultdict(list)
    exception_layer_scopes = defaultdict(set)
    for row in active.get("threatexceptionrulebase_data", ()):
        uid, scope = _uid(row.get("objid")), _uid(row.get("domainid"))
        if uid and scope:
            exception_layer_matches[(scope, uid)].append(row)
            exception_layer_scopes[uid].add(scope)
    exception_rules = _scoped_rows(active.get("threatexceptionrule_data", ()))
    https_layers = _scoped_rows(active.get("tlsinspectionrulebase_data", ()))
    https_sections = _scoped_rows(active.get("tlsrulebasesection_data", ()))
    https_rules = _scoped_rows(active.get("tlsrule_data", ()))

    policy_layers_map: dict[tuple, list[tuple[int | None, str]]] = defaultdict(list)
    for row in active.get("ct_policy_with_layers_layers_data", ()):
        owner = row.get("owner_id")
        layer_id = row.get("layers")
        if owner and layer_id:
            order = _number(row.get("layer_order"))
            policy_layers_map[(row.get("domainid"), owner)].append((order, layer_id))
    for (domain, owner), items in policy_layers_map.items():
        orders = [order for order, _ in items]
        layer_ids = [layer_id for _, layer_id in items]
        if None in orders or len(set(orders)) != len(orders) or len(set(layer_ids)) != len(layer_ids):
            if diagnostics is not None:
                diagnostics.append({
                    "type": "backup-layer-order-conflict", "name": "ct_policy_with_layers_layers_data",
                    "domainid": domain, "owner_uid": owner, "semantics": "unverified-layer-order",
                })
        else:
            items.sort(key=lambda pair: pair[0])

    elis_by_owner: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for eli in active.get("rulebaseentitylocalinstance_data", ()):
        owner = eli.get("owner")
        elis_by_owner[(eli.get("domainid"), owner)].append(eli)

    inline_links = defaultdict(list)
    inline_link_count = 0
    for link in active.get("accessinlinerulebaseentity_data", ()):
        domain, owner, layer = link.get("domainid"), link.get("grandrulebaseowner"), link.get("inlinelayerrulebase")
        if all(_uid(value) for value in (domain, owner, layer, link.get("objid"))):
            inline_link_count += 1
            if inline_link_count > 100_000 or len(inline_links[(domain, owner, layer)]) >= 2048:
                raise CollectionError("Check Point inline-layer references exceed the record limit.")
            inline_links[(domain, owner, layer)].append(link.get("objid"))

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
    nat_relations: dict[tuple, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for tbl, (col, api_field) in nat_field_map.items():
        for row in active.get(tbl, ()):
            owner = row.get("owner_id")
            val = row.get(col)
            if owner and val:
                nat_relations[(row.get("domainid"), owner)][api_field].append(val)

    threat_field_map = {
        "ct_threat_rule_src_field_srcs_data": ("owner_id", "srcs", "source"),
        "ct_threat_rule_dst_field_dsts_data": ("owner_id", "dsts", "destination"),
        "ct_threat_rule_svc_field_svcs_data": ("owner_id", "svcs", "service"),
        "ct_threat_rule_scope_field_scope_data": ("owner_id", "scope", "protected-scope"),
        "threatrule_installontargets_data": ("threatrule_objid", "installontargets", "install-on"),
        "ct_threat_exception_rule_src_field_srcs_data": ("owner_id", "srcs", "source"),
        "ct_threat_exception_rule_dst_field_dsts_data": ("owner_id", "dsts", "destination"),
        "ct_threat_exception_rule_svc_field_svcs_data": ("owner_id", "svcs", "service"),
        "ct_threat_exception_rule_scope_field_scope_data": ("owner_id", "scope", "protected-scope"),
        "threatexceptionrule_installontargets_data": ("threatexceptionrule_objid", "installontargets", "install-on"),
    }
    threat_relations: dict[tuple, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for table, (owner_field, value_field, target) in threat_field_map.items():
        for row in active.get(table, ()):
            owner, value = row.get(owner_field), _uid(row.get(value_field))
            if owner and value:
                threat_relations[(row.get("domainid"), owner)][target].append(value)

    # 3. Packages + Access & NAT rulebases
    packages_payload: list[dict[str, Any]] = []
    emitted_access_layers: set[tuple[str | None, str]] = set()
    emitted_nat_rulebases: set[tuple[str | None, str]] = set()
    package_scopes: dict[tuple, list[str]] = defaultdict(list)
    placement_diagnostics: dict[str, int] = {}

    def missing_policy_link(domain, owner, field, target):
        if diagnostics is not None and target:
            diagnostics.append({"type": "backup-policy-link", "name": field, "domainid": domain,
                                "owner_uid": owner, "target_uid": target, "status": "missing-in-scope",
                                "semantics": "unverified"})

    def build_access_rule(rule_row: dict[str, Any], eli: dict[str, Any], rule_num: int) -> dict[str, Any]:
        dom_id = rule_row.get("domainid")
        enabled = _flag(eli.get("enabled"))
        if _flag(eli.get("effectivelyenabled")) is False:
            enabled = False
        action_id = rule_row.get("ruleactionsetting_action")
        action_row = actions_by_id.get((dom_id, action_id))
        if action_row is None:
            shared = [row for (scope, uid), row in actions_by_id.items()
                      if uid == action_id and _BUILTIN_DOMAIN_PRIORITY.get(scope or "", 99) in (1, 2, 3)]
            action_row = shared[0] if len(shared) == 1 else None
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
        track_row = tracks_by_id.get((dom_id, track_id))
        if track_row is None and track_id:
            shared = [row for (scope, uid), row in tracks_by_id.items()
                      if uid == track_id and _BUILTIN_DOMAIN_PRIORITY.get(scope or "", 99) in (1, 2, 3)]
            track_row = shared[0] if len(shared) == 1 else None

        def refs(field_name: str) -> list[dict[str, Any]] | None:
            raw_list = rule_row.get(field_name)
            if not isinstance(raw_list, list):
                return None
            return [index.resolve_ref(uid, dom_id) for uid in raw_list]

        rule_obj: dict[str, Any] = {
            "uid": rule_row["objid"],
            "name": rule_row.get("name") or "",
            "type": "access-rule",
            "rule-number": _rule_number(rule_row.get("num")),
            "backup-source-rule-number": rule_row.get("num"),
            "backup-position": eli.get("position_"),
            "backup-ordering": "unverified",
            "backup-placement-enabled": _flag(eli.get("enabled")),
            "backup-effectively-enabled": _flag(eli.get("effectivelyenabled")),
            "enabled": enabled,
            "source": refs("srcs"),
            "destination": refs("dsts"),
            "service": refs("svcs"),
            "content": refs("datatypes"),
            "source-negate": _flag(rule_row.get("src_negated")),
            "destination-negate": _flag(rule_row.get("dst_negated")),
            "service-negate": _flag(rule_row.get("svc_negated")),
            "content-negate": _flag(rule_row.get("datatypes_negated")),
            "backup-application-negate": _flag(rule_row.get("app_negated")),
            "action": action_val,
            "track": track_val,
            "vpn": refs("vpn"),
            "time": refs("timeobjects"),
            "install-on": refs("installontargets"),
        }
        if track_row:
            track_settings = _backup_scalar_fields(track_row, (
                "applicationlevel", "datalevel", "enableaccounting", "enablelogperconnection",
                "enablelogpersession", "includemode", "overrideglobaltimeout", "supportanycontent", "timeout",
            ))
            for field in ("trackingtype", "alerttype"):
                if value := _fwset_scalar(track_row.get(field)):
                    track_settings[field] = value
            rule_obj["backup-track-settings"] = track_settings
        apps = refs("applications")
        if apps:
            rule_obj["services-and-applications"] = apps
        if rule_row.get("comments"):
            rule_obj["comments"] = rule_row["comments"]
        source_fields = _rule_source_fields(rule_row)
        captive_portal = _flag(rule_row.get("enablecaptiveportal"))
        if captive_portal is not None:
            rule_obj["backup-captive-portal-enabled"] = captive_portal
        if source_fields:
            rule_obj["backup-source-fields"] = source_fields
        inline_id = rule_row.get("inlinelayer")
        if inline_id:
            if links := inline_links.get((dom_id, eli.get("owner"), inline_id)):
                rule_obj["backup-inline-placement-evidence"] = {
                    "source_table": "accessinlinerulebaseentity_data", "link_uids": links,
                    "semantics": "scoped-candidate-link",
                }
            inline_layer = layers_by_id.get((dom_id, inline_id))
            rule_obj["inline-layer"] = {
                "uid": inline_id,
                "name": inline_layer.get("name") if inline_layer else inline_id,
                "type": "access-layer",
            }
        return rule_obj

    def build_nat_rule(rule_row: dict[str, Any], eli: dict[str, Any], rule_num: int) -> dict[str, Any]:
        uid = rule_row["objid"]
        dom_id = rule_row.get("domainid")
        enabled = _flag(eli.get("enabled"))
        if _flag(eli.get("effectivelyenabled")) is False:
            enabled = False
        rels = nat_relations.get((dom_id, uid), {})
        method = (rule_row.get("natmethod") or "").strip().lower() or None
        nat_obj: dict[str, Any] = {
            "uid": uid,
            "name": rule_row.get("name") or "",
            "type": "nat-rule",
            "rule-number": _rule_number(rule_row.get("num")),
            "backup-source-rule-number": rule_row.get("num"),
            "backup-position": eli.get("position_"),
            "backup-ordering": "unverified",
            "backup-placement-enabled": _flag(eli.get("enabled")),
            "backup-effectively-enabled": _flag(eli.get("effectivelyenabled")),
            "enabled": enabled,
            "method": method,
            "auto-generated": _flag(rule_row.get("autogenerated")),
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
        if source_fields := _backup_scalar_fields(rule_row, ("ruleblocknumber",)):
            nat_obj["backup-source-fields"] = source_fields
        return nat_obj

    def build_threat_rule(rule_row: dict[str, Any], eli: dict[str, Any], rule_num: int) -> dict[str, Any]:
        domain = rule_row.get("domainid")
        relations = threat_relations.get((domain, rule_row["objid"]), {})
        action_id = _uid(rule_row.get("action"))
        profile = threat_profiles.get((domain, action_id))
        enabled = _flag(eli.get("enabled"))
        if _flag(eli.get("effectivelyenabled")) is False:
            enabled = False
        obj = {
            "uid": rule_row["objid"], "name": rule_row.get("name") or "", "type": "threat-rule",
            "rule-number": _rule_number(rule_row.get("num")), "enabled": enabled,
            "backup-source-rule-number": rule_row.get("num"),
            "backup-position": eli.get("position_"), "backup-ordering": "unverified",
            "backup-placement-enabled": _flag(eli.get("enabled")),
            "backup-effectively-enabled": _flag(eli.get("effectivelyenabled")),
            "source-negate": _flag(rule_row.get("src_negated")),
            "destination-negate": _flag(rule_row.get("dst_negated")),
            "service-negate": _flag(rule_row.get("svc_negated")),
            "protected-scope-negate": _flag(rule_row.get("scope_negated")),
            "action": index.resolve_ref(action_id, domain) if action_id else None,
            "track": index.resolve_ref(rule_row["track"], domain) if _uid(rule_row.get("track")) else None,
        }
        if profile:
            obj["profile"] = profile.get("name") or action_id
        source_fields = {}
        for field in ("enableeventapp", "enableforensics", "ipsrule", "packetcapture", "performanceoptimized"):
            if (flag := _flag(rule_row.get(field))) is not None:
                source_fields[field] = flag
        if (rule_type := _number(rule_row.get("ruletype"))) is not None:
            source_fields["ruletype"] = rule_type
        if (exception_uid := _uid(rule_row.get("exceptions"))) is not None:
            source_fields["exceptions"] = exception_uid
            scope = _uid(domain)
            candidates = exception_layer_matches.get((scope, exception_uid), ())
            evidence = {
                "source-field": "threatrule_data.exceptions",
                "target-table": "threatexceptionrulebase_data",
                "target-uid": exception_uid,
                "semantics": "revision-selected-candidate-not-installed-policy",
            }
            if not scope:
                evidence["status"] = "scope-unverified"
            elif len(candidates) == 1:
                evidence["status"] = "same-domain-rulebase-candidate"
                evidence["target-domain-uid"] = scope
                if candidates[0].get("name"):
                    evidence["target-name"] = candidates[0]["name"]
            elif candidates:
                evidence["status"] = "ambiguous-in-domain"
            elif exception_layer_scopes.get(exception_uid):
                evidence["status"] = "other-domain-only"
            else:
                evidence["status"] = "missing-rulebase-in-selected-revisions"
            obj["backup-exception-rulebase-evidence"] = evidence
        if source_fields:
            obj["backup-threat-source-fields"] = source_fields
        for field, values in relations.items():
            obj[field] = [index.resolve_ref(uid, domain) for uid in values]
        return obj

    def build_https_rule(rule_row: dict[str, Any], eli: dict[str, Any], rule_num: int) -> dict[str, Any]:
        domain = rule_row.get("domainid")
        action_id = _uid(rule_row.get("action"))
        action = actions_by_id.get((domain, action_id))
        if action is None and action_id:
            shared = [row for (scope, uid), row in actions_by_id.items()
                      if uid == action_id and _BUILTIN_DOMAIN_PRIORITY.get(scope or "", 99) in (1, 2, 3)]
            action = shared[0] if len(shared) == 1 else None
        enabled = _flag(eli.get("enabled"))
        if _flag(eli.get("effectivelyenabled")) is False:
            enabled = False
        obj = {
            "uid": rule_row["objid"], "name": rule_row.get("name") or "", "type": "https-rule",
            "rule-number": _rule_number(rule_row.get("num")), "enabled": enabled,
            "backup-source-rule-number": rule_row.get("num"), "backup-position": eli.get("position_"),
            "backup-ordering": "unverified", "backup-placement-enabled": _flag(eli.get("enabled")),
            "backup-effectively-enabled": _flag(eli.get("effectivelyenabled")),
            "source-negate": _flag(rule_row.get("src_negated")),
            "destination-negate": _flag(rule_row.get("dst_negated")),
            "service-negate": _flag(rule_row.get("svc_negated")),
            "site-category-negate": _flag(rule_row.get("app_negated")),
            "action": ({"uid": action_id, "name": action.get("displayname") or action.get("name") or action_id,
                        "type": "rulebase-action"} if action else
                       index.resolve_ref(action_id, domain) if action_id else None),
        }
        for field, target in (("srcs", "source"), ("dsts", "destination"), ("svcs", "service"),
                              ("sitecategories", "site-categories"), ("blades", "blades"),
                              ("installontargets", "install-on")):
            values = rule_row.get(field)
            if isinstance(values, list):
                obj[target] = [index.resolve_ref(uid, domain) for uid in values]
        for field in ("track", "certificate"):
            uid = _uid(rule_row.get(field))
            if uid:
                obj[field] = index.resolve_ref(uid, domain)
        return obj

    def build_exception_rule(rule_row, eli, rule_num):
        normalized = {**rule_row, "src_negated": rule_row.get("srcs_negated"),
                      "dst_negated": rule_row.get("dsts_negated"), "svc_negated": rule_row.get("svcs_negated")}
        return {**build_threat_rule(normalized, eli, rule_num), "type": "threat-exception-rule",
                "backup-protection-site-negate": _flag(rule_row.get("protection_site_negated")),
                "backup-has-blade-exceptions": _flag(rule_row.get("hasbladeexceptions"))}

    def policy_evidence(rule_row, eli, kind):
        enabled = _flag(eli.get("enabled"))
        if _flag(eli.get("effectivelyenabled")) is False:
            enabled = False
        return {"uid": rule_row["objid"], "name": rule_row.get("name") or "", "type": kind,
                "rule-number": _rule_number(rule_row.get("num")), "enabled": enabled,
                "backup-source-rule-number": rule_row.get("num"), "backup-position": eli.get("position_"),
                "backup-ordering": "unverified", "backup-placement-enabled": _flag(eli.get("enabled")),
                "backup-effectively-enabled": _flag(eli.get("effectivelyenabled"))}

    def build_implied_rule(rule_row, eli, rule_num):
        domain = rule_row.get("domainid")
        obj = policy_evidence(rule_row, eli, "implied-rule")
        action_id = _uid(rule_row.get("ruleactionsetting_action"))
        action = actions_by_id.get((domain, action_id))
        obj.update({"position-code": rule_row.get("impliedposition"),
                    "source-negate": _flag(rule_row.get("negatesrcs")),
                    "destination-negate": _flag(rule_row.get("negatedsts")),
                    "service-negate": _flag(rule_row.get("negateservices")),
                    "action": ({"uid": action_id, "name": action.get("displayname") or action.get("name") or action_id,
                                "type": "rulebase-action"} if action else
                               index.resolve_ref(action_id, domain) if action_id else None)})
        if (portal := _flag(rule_row.get("enablecaptiveportal"))) is not None:
            obj["backup-captive-portal-enabled"] = portal
        if fields := _rule_source_fields(rule_row):
            obj["backup-source-fields"] = fields
        for field, target in (("srcs", "source"), ("dsts", "destination"), ("services", "service"),
                              ("vpn", "vpn"), ("installontargets", "install-on")):
            if isinstance(rule_row.get(field), list):
                obj[target] = [index.resolve_ref(uid, domain) for uid in rule_row[field]]
        if _uid(rule_row.get("track")):
            obj["track"] = index.resolve_ref(rule_row["track"], domain)
        return obj

    def build_mobile_rule(rule_row, eli, rule_num, kind):
        domain = rule_row.get("domainid")
        obj = policy_evidence(rule_row, eli, "mobile-access-rule")
        obj.update({"policy-kind": kind, "rule-type": rule_row.get("type"), "condition": rule_row.get("condition"),
                    "implied": _flag(rule_row.get("implied"))})
        profile = _uid(rule_row.get("mobileprofile"))
        if profile:
            obj["mobile-profile"] = index.resolve_ref(profile, domain)
        for field, target in (("applications", "applications"), ("usergroups", "user-groups"),
                              ("installontargets", "install-on")):
            if isinstance(rule_row.get(field), list):
                obj[target] = [index.resolve_ref(uid, domain) for uid in rule_row[field]]
        return obj

    for pkg in active.get("policypackage_data", ()):
        pkg_uid = pkg.get("objid")
        if not pkg_uid:
            continue
        pkg_name = pkg.get("name") or pkg_uid
        pkg_dom_id = pkg.get("domainid")
        dom_meta = index.domain_meta(pkg_dom_id)
        container = containers_by_id.get((pkg_dom_id, pkg.get("accesspolicycontainer")))
        if pkg.get("accesspolicycontainer") and container is None:
            missing_policy_link(pkg_dom_id, pkg_uid, "access-policy-container", pkg["accesspolicycontainer"])
        access_policy_id = container.get("accesspolicy") if container else None
        nat_policy_id = container.get("natpolicy") if container else None
        if access_policy_id and (pkg_dom_id, access_policy_id) not in access_policies_by_id:
            missing_policy_link(pkg_dom_id, pkg_uid, "access-policy", access_policy_id)
        if nat_policy_id and (pkg_dom_id, nat_policy_id) not in nat_policies_by_id:
            missing_policy_link(pkg_dom_id, pkg_uid, "nat-policy", nat_policy_id)

        pkg_layers: list[dict[str, Any]] = []
        if access_policy_id:
            for layer_order, layer_id in policy_layers_map.get((pkg_dom_id, access_policy_id), ()):
                layer_row = layers_by_id.get((pkg_dom_id, layer_id))
                if layer_row is None:
                    pkg_layers.append({"uid": layer_id, "name": layer_id, "type": "access-layer",
                                       "backup-layer-order": layer_order, "backup-ordering": "unverified",
                                       "backup-layer-link-status": "missing-in-scope"})
                    missing_policy_link(pkg_dom_id, access_policy_id, "access-layer", layer_id)
                    continue
                layer_name = layer_row.get("name") or layer_id
                package_scopes[(pkg_dom_id, layer_id)].append(pkg_uid)
                pkg_layers.append({"uid": layer_id, "name": layer_name, "type": "access-layer",
                                   "backup-layer-order": layer_order, "backup-ordering": "unverified"})
                if (pkg_dom_id, layer_id) not in emitted_access_layers:
                    emitted_access_layers.add((pkg_dom_id, layer_id))
                    rulebase = _build_eli_tree(
                        elis_by_owner.get((pkg_dom_id, layer_id), []),
                        _domain_rows(access_sections_by_id, pkg_dom_id),
                        _domain_rows(access_rules_by_id, pkg_dom_id),
                        "access-section",
                        build_access_rule,
                        candidate_order=True,
                        diagnostics=placement_diagnostics,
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
                            "backup-layer-order": layer_order,
                            "backup-ordering": "unverified",
                            "firewall": _flag(layer_row.get("firewallon")),
                            "applications-and-url-filtering": _flag(layer_row.get("applicationssiteson")),
                            "shared": _flag(layer_row.get("sharedlayer")),
                            "implicit-cleanup-action": {"t": "drop", "f": "accept"}.get(layer_row.get("implicitcleanupdrop")),
                            "rulebase": rulebase,
                        },
                    })
                    if layer_row.get("comments"):
                        responses[-1]["data"]["comments"] = sanitize_raw_text(str(layer_row["comments"]))
                    if source_fields := _backup_scalar_fields(layer_row, ("dataawarenesson", "mobileaccesson",
                                                                          "simplifiedvpnmode", "xffdetectionon",
                                                                          "defaultaction", "dynamiclayer")):
                        responses[-1]["data"]["backup-source-fields"] = source_fields

        nat_rb_id = None
        if nat_policy_id:
            nat_pol = nat_policies_by_id.get((pkg_dom_id, nat_policy_id))
            nat_rb_id = nat_pol.get("rulebase") if nat_pol else None
            if nat_rb_id and (pkg_dom_id, nat_rb_id) not in nat_rulebases_by_id:
                missing_policy_link(pkg_dom_id, nat_policy_id, "nat-rulebase", nat_rb_id)
                nat_rb_id = None
            if nat_rb_id:
                package_scopes[(pkg_dom_id, nat_rb_id)].append(pkg_uid)
            if nat_rb_id and (pkg_dom_id, nat_rb_id) not in emitted_nat_rulebases:
                emitted_nat_rulebases.add((pkg_dom_id, nat_rb_id))
                nat_rb_row = nat_rulebases_by_id.get((pkg_dom_id, nat_rb_id), {})
                nat_name = nat_rb_row.get("name") or nat_pol.get("name") or pkg_name
                nat_rulebase = _build_eli_tree(
                    elis_by_owner.get((pkg_dom_id, nat_rb_id), []),
                    _domain_rows(nat_sections_by_id, pkg_dom_id),
                    _domain_rows(nat_rules_by_id, pkg_dom_id),
                    "nat-section",
                    build_nat_rule,
                    candidate_order=True,
                    diagnostics=placement_diagnostics,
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
        explicit_targets = specific_targets.get((pkg_dom_id, pkg_uid), ())
        if explicit_targets:
            target_uids = {target.get("uid") for target in targets}
            for target_uid in dict.fromkeys(explicit_targets):
                target = index.resolve_ref(target_uid, pkg_dom_id)
                if target["uid"] not in target_uids:
                    targets.append(target)
                    target_uids.add(target["uid"])
        pkg_obj: dict[str, Any] = {
            "uid": pkg_uid,
            "name": pkg_name,
            "type": "package",
            "access": _flag(pkg.get("useaccesspolicy")),
            "nat-policy": _flag(pkg.get("usenatpolicy")),
            "access-layers": pkg_layers,
            "installation-targets": targets,
            "backup-access-policy-uid": access_policy_id,
            "backup-nat-policy-uid": nat_policy_id,
            "backup-nat-rulebase-uid": nat_rb_id,
        }
        if isinstance(pkg_targets, str) and pkg_targets.isdecimal():
            pkg_obj["backup-installation-target-mode"] = pkg_targets
        excluded = excluded_targets.get((pkg_dom_id, pkg_uid), ())
        if excluded:
            pkg_obj["backup-excluded-installation-targets"] = [
                index.resolve_ref(uid, pkg_dom_id) for uid in dict.fromkeys(excluded)
            ]
        if pkg.get("comments"):
            pkg_obj["comments"] = sanitize_raw_text(str(pkg["comments"]))
        if source_fields := _backup_scalar_fields(pkg, ("usethreatpolicy", "usetlspolicy", "usedesktopsecuritypolicy",
                                                         "useqospolicy", "traditionalvpn")):
            pkg_obj["backup-source-fields"] = source_fields
        policy_links = {field: uid for field in ("threatpolicy", "tlsinspectionpolicy", "simplifiedthreatpolicy")
                        if (uid := _uid(pkg.get(field)))}
        if policy_links:
            pkg_obj["backup-policy-links"] = policy_links
        if dom_meta:
            pkg_obj["domain"] = dom_meta
        packages_payload.append(pkg_obj)

    if packages_payload:
        responses.append({"command": "show-packages", "data": {"objects": packages_payload}})

    # Emit any remaining access layers (e.g. inline layers not directly listed in ct_policy_with_layers)
    for (dom_id, layer_id), layer_row in layers_by_id.items():
        if (dom_id, layer_id) in emitted_access_layers:
            continue
        elis = elis_by_owner.get((dom_id, layer_id))
        if not elis:
            continue
        dom_meta = index.domain_meta(dom_id)
        layer_name = layer_row.get("name") or layer_id
        rulebase = _build_eli_tree(
            elis,
            _domain_rows(access_sections_by_id, dom_id),
            _domain_rows(access_rules_by_id, dom_id),
            "access-section",
            build_access_rule,
            candidate_order=True,
            diagnostics=placement_diagnostics,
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
        if layer_row.get("comments"):
            responses[-1]["data"]["comments"] = sanitize_raw_text(str(layer_row["comments"]))
        if source_fields := _backup_scalar_fields(layer_row, ("dataawarenesson", "mobileaccesson",
                                                              "simplifiedvpnmode", "xffdetectionon",
                                                              "defaultaction", "dynamiclayer")):
            responses[-1]["data"]["backup-source-fields"] = source_fields

    # Threat layers have their own rulebases. Package association is not inferred.
    for (domain, layer_id), layer in threat_layers.items():
        placements = elis_by_owner.get((domain, layer_id))
        if not placements:
            continue
        name = layer.get("name") or layer_id
        tree = _build_eli_tree(
            placements, _domain_rows(threat_sections, domain), _domain_rows(threat_rules, domain),
            "threat-section", build_threat_rule, diagnostics=placement_diagnostics,
        )
        dom_meta = index.domain_meta(domain)
        responses.append({
            "command": "show-threat-rulebase", "domain": dom_meta["name"] if dom_meta else None,
            "domain_uid": domain, "layer": name, "layer_uid": layer_id,
            "data": {"uid": layer_id, "name": name, "rulebase": [
                {"uid": layer_id, "name": name, "type": "threat-layer", "rulebase": tree},
            ]},
        })

    # HTTPS inspection has its own rulebase and action semantics.
    for (domain, layer_id), layer in https_layers.items():
        placements = elis_by_owner.get((domain, layer_id))
        if not placements:
            continue
        name = layer.get("name") or layer_id
        tree = _build_eli_tree(
            placements, _domain_rows(https_sections, domain), _domain_rows(https_rules, domain),
            "https-section", build_https_rule, diagnostics=placement_diagnostics,
        )
        dom_meta = index.domain_meta(domain)
        responses.append({"command": "show-https-rulebase", "domain": dom_meta["name"] if dom_meta else None,
                          "domain_uid": domain, "layer": name, "layer_uid": layer_id,
                          "data": {"uid": layer_id, "name": name, "rulebase": tree,
                                   "backup-layer-type": layer.get("tlsinspectionlayertype"),
                                   "shared": _flag(layer.get("sharedlayer"))}})

    # Exception rulebases remain separate until their parent policy is explicit.
    for (domain, layer_id), layer in exception_layers.items():
        placements = elis_by_owner.get((domain, layer_id))
        if not placements:
            continue
        tree = _build_eli_tree(placements, {}, _domain_rows(exception_rules, domain),
                              "threat-section", build_exception_rule, diagnostics=placement_diagnostics)
        dom_meta = index.domain_meta(domain)
        name = layer.get("name") or layer_id
        responses.append({"command": "show-threat-rule-exception-rulebase", "domain": dom_meta["name"] if dom_meta else None,
                          "domain_uid": domain, "layer": name, "layer_uid": layer_id,
                          "data": {"uid": layer_id, "name": name, "rulebase": tree}})

    # These backup-only responses preserve explicit placements without claiming
    # a published policy or an official Management API response shape.
    for layer_table, section_table, rule_table, command, kind in (
        ("impliedrulebase_data", "impliedsection_data", "impliedrule_data", "backup/implied-rulebase", "implied"),
        ("mobileapplicationsrulebase_data", "mobileapplicationsrulebasesection_data", "mobileapplicationsrule_data",
         "backup/mobile-applications-rulebase", "mobile-applications"),
        ("mobileprofilerulebase_data", "mobileprofilerulebasesections_data", "mobileprofilerule_data",
         "backup/mobile-profile-rulebase", "mobile-profile"),
    ):
        sections = _scoped_rows(active.get(section_table, ()))
        rules = _scoped_rows(active.get(rule_table, ()))
        for (domain, layer_id), layer in _scoped_rows(active.get(layer_table, ())).items():
            placements = elis_by_owner.get((domain, layer_id))
            if not placements:
                continue
            builder = build_implied_rule if kind == "implied" else (
                lambda row, eli, number, kind=kind: build_mobile_rule(row, eli, number, kind)
            )
            tree = _build_eli_tree(placements, _domain_rows(sections, domain), _domain_rows(rules, domain),
                                   kind + "-section", builder, diagnostics=placement_diagnostics)
            dom_meta = index.domain_meta(domain)
            name = layer.get("name") or layer_id
            responses.append({"command": command, "domain": dom_meta["name"] if dom_meta else None,
                              "domain_uid": domain, "layer": name, "layer_uid": layer_id,
                              "data": {"uid": layer_id, "name": name, "rulebase": tree}})

    # Emit candidate profile identities, not inferred enabled blades or settings.
    for row in active.get("threatpreventionprofile_data", ()):
        uid = _source_uid(row)
        if not uid:
            continue
        profile = {"uid": uid, "name": row.get("name") or uid,
                   "type": "threat-profile", "backup-profile-semantics": "candidate-identity-only"}
        if domain := index.domain_meta(row.get("domainid")):
            profile["domain"] = domain
        by_command["show-threat-profiles"].append(profile)

    # Retain only application identities actually referenced by candidate rules.
    app_evidence = Counter()
    cross_domain_evidence = defaultdict(Counter)
    emitted_applications = {}
    for table, fields in (("accessctrlrule_data", ("applications", "svcs")),
                          ("mobileapplicationsrule_data", ("applications",)),
                          ("tlsrule_data", ("sitecategories", "svcs"))):
        for row in active.get(table, ()):
            for field in fields:
                values = row.get(field)
                if not isinstance(values, list):
                    continue
                for uid in values:
                    owner = row.get("domainid")
                    candidate = index.lookup(uid, owner)
                    candidate_only = candidate is None
                    if candidate_only:
                        matches = index.by_uid.get(uid, ())
                        applications = [item for item in matches if index.application_type(item)]
                        if applications:
                            app_evidence["unresolved_scope"] += 1
                        # Only a unique, explicitly classified index-backed definition
                        # may be inventoried. Do not resolve the rule across domains.
                        if (len(matches) != 1 or len(applications) != 1
                                or (owner, uid) in index.ambiguous_aliases):
                            continue
                        candidate = applications[0]
                        if ((candidate.get("cpmitable") or "").strip().lower() != "appfw_objects"
                                or candidate.get("domainid") not in domains_by_id
                                or owner not in domains_by_id or candidate.get("domainid") == owner):
                            continue
                    application_type = index.application_type(candidate)
                    if not application_type:
                        continue
                    key = (candidate.get("domainid") or "", candidate["objid"])
                    if candidate_only:
                        assigned = any(item["global-domain"] == key[0]
                                       for item in domain_assignments.get(owner, ()))
                        status = "assignment-candidate" if assigned else "no-explicit-assignment"
                        cross_domain_evidence[key][(owner, status)] += 1
                        app_evidence["cross_domain_identity_occurrences"] += 1
                    else:
                        app_evidence["scoped_reference_occurrences"] += 1
                    if key in emitted_keys:
                        continue
                    application = {
                        "uid": _source_uid(candidate) or candidate["objid"],
                        "name": candidate.get("name") or candidate["objid"],
                        "type": application_type,
                        "backup-application-class": candidate.get("cpmitype"),
                        "backup-application-identity": "index-corroborated",
                    }
                    if candidate_only:
                        application["backup-visibility"] = "cross-domain-candidate-only"
                    if domain := index.domain_meta(candidate.get("domainid")):
                        application["domain"] = domain
                    command = {"application-site-category": "show-application-site-categories",
                               "application-site-group": "show-application-site-groups"}.get(
                                   application_type, "show-application-sites")
                    by_command[command].append(application)
                    emitted_applications[key] = application
                    emitted_keys.add(key)
                    app_evidence["emitted_identities"] += 1
    for key, evidence in cross_domain_evidence.items():
        if key in emitted_applications:
            emitted_applications[key]["backup-visibility"] = "cross-domain-candidate-only"
            emitted_applications[key]["backup-cross-domain-references"] = [
                {"referencing-domain": owner, "assignment-evidence": status,
                 "reference-occurrences": count, "visibility-verified": False}
                for (owner, status), count in sorted(evidence.items())
            ]
    if diagnostics is not None and app_evidence:
        diagnostics.append({"type": "backup-application-reference-coverage",
                            "name": "Referenced application identities", "counts": dict(app_evidence),
                            "semantics": "candidate-identity-matches"})

    # Emit object commands in deterministic order
    for cmd in sorted(by_command):
        responses.append({"command": cmd, "data": {"objects": by_command[cmd]}})

    if diagnostics is not None and placement_diagnostics:
        diagnostics.append({
            "type": "backup-policy-placement-coverage", "name": "rulebaseentitylocalinstance_data",
            "counts": placement_diagnostics, "semantics": "position-encoding-unverified",
        })
    if diagnostics is not None:
        _policy_placement_coverage(active, responses, elis_by_owner, package_scopes, nat_relations, diagnostics, index)
        _append_security_and_identity_evidence(active, diagnostics)

    return responses


_SECRET_KEY_SUBSTRINGS = ("password", "passwd", "secret", "private_key", "passphrase", "token", "community", "cert_key")
_MAX_SECURITY_EVIDENCE_ITEMS = 500


def _safe_meta_fields(fw: dict[str, Any], allowed: tuple[str, ...]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in allowed:
        if any(s in key.lower() for s in _SECRET_KEY_SUBSTRINGS):
            continue
        val = fw.get(key)
        if isinstance(val, bool):
            out[key] = val
        elif isinstance(val, int):
            out[key] = val
        elif isinstance(val, str) and val.strip():
            flag = _fwset_flag(val)
            out[key] = flag if flag is not None else sanitize_raw_text(val.strip()[:256])
    return out


_FAST_INSPECT_HANDLER = re.compile(r':inspect_handler\s*\(\s*"?([^"\s)]+)"?\s*\)')
_FAST_ADDED_BY = re.compile(r':added_by\s*\(\s*(?:"([^"]*)"|([^\s)]+))\s*\)')
_FAST_STATUS = re.compile(r':status\s*\(\s*(?:"([^"]*)"|([^\s)]+))\s*\)')


def _append_security_and_identity_evidence(active: dict[str, list[dict[str, Any]]], diagnostics: list[dict[str, Any]]) -> None:
    """Append safe, bounded LDAP, auth realm, UserCheck, tracking, SSL CA, and IPS catalog evidence."""
    ca_added_by: Counter[str] = Counter()
    ca_statuses: Counter[str] = Counter()
    ca_total = 0
    ips_handlers: Counter[str] = Counter()
    ips_total = 0
    added = 0

    for row in active.get("dleobjectderef_data", ()):
        tbl = (row.get("cpmitable") or "").strip().lower()
        ct = (row.get("cpmitype") or "").strip().lower()
        if tbl not in {
            "ldap", "authentication_objects", "user_check_interactions",
            "rulebase_tracks", "tracks", "ssl_inspection", "ips_signatures",
        }:
            continue
        raw_fw = row.get("fwset")
        if tbl == "ips_signatures":
            ips_total += 1
            if isinstance(raw_fw, str) and (match := _FAST_INSPECT_HANDLER.search(raw_fw)):
                ips_handlers[match.group(1)[:80]] += 1
            continue

        if tbl == "ssl_inspection" and ct == "trusted_ca_cert":
            ca_total += 1
            if isinstance(raw_fw, str):
                if m_added := _FAST_ADDED_BY.search(raw_fw):
                    val = m_added.group(1) if m_added.group(1) is not None else m_added.group(2)
                    ca_added_by[val.strip()[:64] if val else "unknown"] += 1
                else:
                    ca_added_by["unknown"] += 1
                if m_status := _FAST_STATUS.search(raw_fw):
                    val = m_status.group(1) if m_status.group(1) is not None else m_status.group(2)
                    ca_statuses[val.strip()[:64] if val else "unknown"] += 1
                else:
                    ca_statuses["unknown"] += 1
            else:
                ca_added_by["unknown"] += 1
                ca_statuses["unknown"] += 1
            continue

        if added >= _MAX_SECURITY_EVIDENCE_ITEMS:
            continue

        uid = _source_uid(row) or row.get("objid")
        name = row.get("name") or uid or tbl
        domain = row.get("domainid")
        fw = _safe_fwset(raw_fw) or {}

        if tbl == "ldap":
            # Only safe presence metadata for Read/Write/Common branches â€” never credentials.
            meta = {
                "has_common_branch": isinstance(fw.get("Common"), dict),
                "has_read_branch": isinstance(fw.get("Read"), dict),
                "has_write_branch": isinstance(fw.get("Write"), dict),
            }
            diagnostics.append({
                "type": "backup-auth-ldap-evidence",
                "name": name,
                "uid": uid,
                "domainid": domain,
                "source_table": tbl,
                "source_class": ct or "ldap_policy",
                "source_fields": meta,
                "semantics": "candidate-metadata-no-secrets",
            })
            added += 1
        elif tbl == "authentication_objects":
            meta = _safe_meta_fields(fw, (
                "display_string", "disabled", "display_in_client",
                "require_password_in_first_challenge", "allow_re_authenticating_with_one_factor",
            ))
            diagnostics.append({
                "type": "backup-auth-realm-evidence",
                "name": name,
                "uid": uid,
                "domainid": domain,
                "source_table": tbl,
                "source_class": ct or "realm_authentication_object",
                "source_fields": meta,
                "semantics": "candidate-metadata-no-secrets",
            })
            added += 1
        elif tbl == "user_check_interactions":
            meta = _safe_meta_fields(fw, (
                "display_name", "blade_name", "action_type", "fallback_action",
                "interaction_type", "default_language", "is_simplified_mode",
            ))
            diagnostics.append({
                "type": "backup-usercheck-evidence",
                "name": name,
                "uid": uid,
                "domainid": domain,
                "source_table": tbl,
                "source_class": ct or "user_check_interaction_scheme",
                "source_fields": meta,
                "semantics": "candidate-metadata-only",
            })
            added += 1
        elif tbl in ("rulebase_tracks", "tracks"):
            meta = _safe_meta_fields(fw, (
                "display_name", "tracking_type", "sort_order", "relevance",
                "alert", "format", "macro", "icon-name",
            ))
            diagnostics.append({
                "type": "backup-tracking-profile-evidence",
                "name": name,
                "uid": uid,
                "domainid": domain,
                "source_table": tbl,
                "source_class": ct or tbl,
                "source_fields": meta,
                "semantics": "candidate-metadata-only",
            })
            added += 1
        elif tbl == "ssl_inspection":
            if ct == "cert_black_listed":
                meta = _safe_meta_fields(fw, ("ca_dn", "serial_number"))
                kind = "backup-ssl-blacklisted-cert-evidence"
            elif ct == "group_of_trusted_ca_certs":
                members = fw.get("trusted_ca_member")
                member_count = len(members) if isinstance(members, list) else (1 if members else 0)
                meta = _safe_meta_fields(fw, ("group_display_name",))
                meta["member_count"] = member_count
                kind = "backup-ssl-ca-group-evidence"
            elif ct == "https_cert_ref_holder":
                meta = _safe_meta_fields(fw, ("display_name",))
                meta["cert_key_configured"] = bool(fw.get("cert_key"))
                kind = "backup-ssl-cert-ref-evidence"
            else:
                meta = _safe_meta_fields(fw, (
                    "ssl_min_ver", "ssl_max_ver", "log_empty_ssl_connections", "log_sessions",
                    "track_dropped_traffic", "track_validation_errors", "drop_from_expired_cert",
                    "drop_from_revoked_cert", "drop_if_crl_cannot_be_reached",
                    "client_failure_bypass", "ssl_inspection_failure_bypass",
                    "certificate_pinned_apps_action", "fetch_crl_timeout",
                ))
                if "ssl_cert_key" in fw:
                    meta["ssl_cert_key_configured"] = bool(fw.get("ssl_cert_key"))
                if not meta:
                    continue
                kind = "backup-ssl-inspection-settings-evidence"
            diagnostics.append({
                "type": kind,
                "name": name,
                "uid": uid,
                "domainid": domain,
                "source_table": tbl,
                "source_class": ct or "global-settings",
                "source_fields": meta,
                "semantics": "candidate-metadata-no-private-keys",
            })
            added += 1

    if ca_total:
        diagnostics.append({
            "type": "backup-ssl-trusted-ca-summary",
            "name": "trusted_ca_cert",
            "counts": {
                "total": ca_total,
                "by_added_by": dict(ca_added_by.most_common(12)),
                "by_status": dict(ca_statuses.most_common(12)),
            },
            "semantics": "catalog-and-custom-ca-summary-no-cert-buffers",
        })
    if ips_total:
        diagnostics.append({
            "type": "backup-ips-catalog-summary",
            "name": "ips_signature",
            "counts": {
                "total": ips_total,
                "by_inspect_handler": dict(ips_handlers.most_common(16)),
            },
            "semantics": "built-in-catalog-summary-not-customer-rules",
        })
