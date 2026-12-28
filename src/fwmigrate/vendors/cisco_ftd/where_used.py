"""Lazy Quick Search projection of typed Cisco FTD configuration and resolved edges."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
import re

from fwmigrate.analysis.objects.ip_match import (
    parse_where_used_query, query_matches_ip_text, query_matches_name,
)
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text


# Collection, result kind, report subsection. Only typed fields are searched.
_COLLECTIONS = (
    ("network_addresses", "Address", "addresses"),
    ("network_groups", "Network group", "address_groups"),
    ("protocol_port_objects", "Service", "services"),
    ("port_object_groups", "Service group", "service_groups"),
    ("security_zones", "Security zone", "security_zones"),
    ("source_interfaces", "Interface", "interfaces"),
    ("device_interfaces", "Interface", "interfaces"),
    ("interfaces", "Interface", "interfaces"),
    ("routes", "Route", "routes"),
    ("static_routes", "Route", "routes"),
    ("address_pools", "VPN address pool", "address_pools"),
    ("prefilter_policies", "Prefilter policy", "prefilter_policies"),
    ("prefilter_rules", "Prefilter rule", "prefilter_rules"),
    ("network_analysis_policies", "Network analysis policy", "network_analysis_policies"),
    ("intrusion_policies", "Intrusion policy", "intrusion_policies"),
    ("dns_policies", "DNS policy", "dns_policies"),
    ("identity_policies", "Identity policy", "identity_policies"),
    ("file_policies", "File policy", "file_policies"),
    ("decryption_policies", "Decryption policy", "decryption_policies"),
    ("s2s_vpn_topologies", "Site-to-site VPN", "vpn_tunnels"),
    ("s2s_vpn_endpoints", "VPN endpoint", ""),
    ("ra_vpn_policies", "Remote access VPN", "ra_vpn_policies"),
    ("ra_vpn_connection_profiles", "VPN connection profile", "ra_vpn_connection_profiles"),
    ("group_policies", "Group policy", "group_policies"),
)
_NAT = ("manual_rules_before_auto", "auto_rules", "manual_rules_after_auto",
        "unclassified_manual_rules", "rules")
_REF_FIELDS = (
    "source_networks", "destination_networks", "source_ports", "destination_ports",
    "source_zones", "destination_zones", "url_categories", "interface", "zone",
    "destination", "gateway", "selected_networks", "protected_networks",
    "original_source", "translated_source", "original_destination", "translated_destination",
    "original_network", "translated_network", "owning_network", "service",
    "source_interface", "destination_interface", "address_pools", "members", "literal_members",
    "base_policy", "prefilter_policy", "network_analysis_policy", "decryption_policy",
    "dns_policy", "identity_policy", "intrusion_policy", "variable_set", "file_policy",
    "original_source_port", "translated_source_port", "original_destination_port",
    "translated_destination_port", "original_source_service", "translated_source_service",
    "original_destination_service", "translated_destination_service", "access_interfaces",
    "connection_profiles", "group_policies", "ike_policies", "ipsec_proposals", "vti",
)
_QUERY_PORT = re.compile(r"^(?:(tcp|udp|sctp)[/ :]+)?(\d{1,5})(?:\s*[-–]\s*(\d{1,5}))?$", re.I)
_UUID = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$", re.I)
_URL_USERINFO = re.compile(r"([a-z][a-z0-9+.-]*://)[^/\s@]+@", re.I)
_URL_SECRET = re.compile(r"([?&](?:password|token|secret|api[_-]?key|access_token)=)[^&#\s]*", re.I)
_SECRET_TEXT = re.compile(
    r"password|passphrase|passcode|phash|authpwd|privpwd|secret|key|token|psk|community|"
    r"sic-|ddns|agent-user-override|authorization|cookie|<", re.I
)


def _safe_text(value):
    if "://" in value:
        value = _URL_USERINFO.sub(r"\1[REDACTED]@", value)
    if "?" in value or "&" in value:
        value = _URL_SECRET.sub(r"\1[REDACTED]", value)
    return sanitize_raw_text(value) if _SECRET_TEXT.search(value) else value


@dataclass(slots=True)
class Document:
    kind: str
    section: str
    source_id: str | None
    name: str
    scope: tuple
    device: str | None
    values: tuple[str, ...]
    ip_values: tuple[str, ...]
    ports: tuple[tuple[str, int, int], ...]
    reference_names: tuple[str, ...]
    parent: str | None = None
    position: int | None = None

    def navigation(self):
        # These report projections expose a stable source or rule identifier.
        supported = {"addresses", "address_groups", "services", "service_groups", "policies", "nat",
                     "routes", "interfaces", "url_objects", "security_zones", "address_pools",
                     "prefilter_policies", "prefilter_rules", "network_analysis_policies",
                     "intrusion_policies", "dns_policies", "identity_policies",
                     "ra_vpn_policies", "ra_vpn_connection_profiles",
                     "group_policies", "access_control_policies", "archived_object_evidence"}
        return {"section": self.section, "id": self.source_id} if (
            self.section in supported and self.source_id and _safe_text(self.source_id) == self.source_id
        ) else None


def _strings(value):
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        return (str(value),)
    if isinstance(value, (tuple, list)):
        return tuple(v for item in value for v in _strings(item))
    if hasattr(value, "value"):
        return _strings(value.value)
    if isinstance(value, dict):
        # Only explicit address/range shapes, never arbitrary source attributes.
        for keys in (("start", "end"), ("ip",), ("cidr",), ("value",)):
            if all(key in value for key in keys):
                return ("-".join(str(value[key]) for key in keys),)
    return ()


def _ports(item):
    protocol = str(getattr(item, "protocol", "") or "").casefold()
    protocol = {"6": "tcp", "17": "udp", "132": "sctp"}.get(protocol, protocol)
    if protocol not in {"tcp", "udp", "sctp"}:
        return ()
    values = _strings(getattr(item, "ports", None))
    port = getattr(item, "port", None)
    end = getattr(item, "end_port", None)
    if port is not None:
        values += (f"{port}-{end}" if end is not None else str(port),)
    result = []
    for value in values:
        match = _QUERY_PORT.fullmatch(value.strip())
        if match:
            lo, hi = int(match[2]), int(match[3] or match[2])
            if 0 <= lo <= hi <= 65535:
                result.append((protocol, lo, hi))
    return tuple(result)


def _document(item, kind, section, parent=None):
    base_kind = kind.removeprefix("Snapshot ")
    name = getattr(item, "name", None) or ""
    scope = (getattr(item, "source_plane", None), getattr(item, "source_context", None),
             getattr(item, "domain_id", None))
    device = getattr(item, "device_id", None)
    values = []
    ip_values = []
    reference_names = []
    if base_kind == "Address":
        literal = _strings(getattr(item, "value", None))
        values.extend(literal)
        if str(getattr(item, "address_type", "")).upper() != "FQDN":
            ip_values.extend(literal)
    if base_kind == "VPN address pool":
        lo, hi = getattr(item, "start_address", None), getattr(item, "end_address", None)
        if lo and hi:
            ip_values.append(f"{lo}-{hi}")
        elif lo:
            ip_values.append(lo)
        values.extend(ip_values)
    if base_kind == "Interface":
        for field in ("address", "ip"):
            ip_values.extend(_strings(getattr(item, field, None)))
        mask = getattr(item, "mask", None)
        if mask and getattr(item, "ip", None):
            ip_values.append(f"{item.ip} {mask}")
        for address in getattr(item, "ipv6_addresses", None) or ():
            prefix = getattr(address, "prefix_length", None)
            ip_values.append(f"{address.address}/{prefix}" if prefix is not None else address.address)
        values.extend(ip_values)
    if base_kind == "Service":
        values.extend(_strings(getattr(item, "protocol", None)))
        values.extend(_strings(getattr(item, "port", None)))
        values.extend(_strings(getattr(item, "ports", None)))
    if base_kind == "URL object":
        # URLObject projection retains the explicit URL literal in this field.
        values.extend(_strings(getattr(item, "raw_extra", {}).get("entries")))
        values.extend(_strings(getattr(item, "raw_extra", {}).get("urls")))
    if kind == "VPN endpoint":
        peer = getattr(item, "peer_ip_address", None)
        if peer:
            values.append(peer)
            ip_values.append(peer)
    if kind == "Route":
        for field in ("destination", "gateway"):
            ref = getattr(item, field, None)
            ip_values.extend(_strings(ref))
        values.extend(ip_values)
    for field in _REF_FIELDS:
        refs = getattr(item, field, None)
        for ref in refs if isinstance(refs, (tuple, list)) else (refs,):
            if isinstance(ref, str):
                reference_names.append(_safe_text(ref))
                if field in {"original_source", "translated_source", "original_destination",
                             "translated_destination", "original_network", "translated_network", "owning_network"}:
                    ip_values.append(ref)
                continue
            if getattr(ref, "name", None):
                reference_names.append(_safe_text(ref.name))
            if hasattr(ref, "value") and ref.value is not None:
                literal = _strings(ref.value)
                values.extend(literal)
                if str(getattr(ref, "source_type", "")).upper() != "FQDN":
                    ip_values.extend(literal)
    if kind == "Access rule":
        urls = getattr(item, "urls", None) or {}
        values.extend(v for v in urls.get("literals", ()) if isinstance(v, str))
    for field in ("description", "comments"):
        text = getattr(item, field, None)
        if isinstance(text, str):
            values.append(text)
    return Document(kind, section, getattr(item, "source_id", None), _safe_text(name), scope, device,
                    tuple(dict.fromkeys(_safe_text(value) for value in values)), tuple(dict.fromkeys(ip_values)),
                    _ports(item) if base_kind == "Service" else (), tuple(dict.fromkeys(reference_names)),
                    _safe_text(parent) if parent else None,
                    getattr(item, "position", None))


class FTDSearchIndex:
    """An in-memory index owned by one parsed selection."""
    def __init__(self, config, derived):
        self.documents = []
        self.reverse = defaultdict(set)
        self.identities = defaultdict(list)
        self.section_ids = defaultdict(int)
        evidence = config.source_metadata.get("archived_device_evidence", {})
        device = evidence.get("device_uuid_candidate") if evidence.get("identity_status") == "CANDIDATE" else None
        domains = {row.get("domain_uuid") for row in evidence.get("interface_records", ())
                   if device and row.get("device_uuid") == device and row.get("domain_uuid")}
        self.device = device
        self.domain = next(iter(domains)) if len(domains) == 1 else None
        for collection, kind, section in _COLLECTIONS:
            for item in getattr(config, collection, ()):
                self._add(item, kind, section)
        for policy in config.access_control_policies:
            self._add(policy, "Access policy", "access_control_policies")
            for rule in policy.rules or ():
                self._add(rule, "Access rule", "policies", policy.name)
        for policy in config.nat_policies:
            self._add(policy, "NAT policy", "nat_policies")
            for collection in _NAT:
                for rule in getattr(policy, collection, None) or ():
                    self._add(rule, "NAT rule", "nat", policy.name)
        for item in config.native_resources:
            if item.source_attributes.get("resource_type") == "URLObject":
                self._add(item, "URL object", "url_objects")
        for item in config.native_resources:
            graph = getattr(derived, "url_group_graph", {}).get(id(item), {})
            if not item.source_id or not graph.get("members"):
                continue
            scope = (item.source_plane, item.source_context, item.domain_id)
            owners = self.identities.get((*scope, item.source_id), ())
            for link in graph["members"]:
                targets = self.identities.get((*scope, link.get("source_id")), ())
                if link.get("status") == "RESOLVED" and len(owners) == len(targets) == 1:
                    self.reverse[targets[0]].add(owners[0])
        # Snapshot definitions remain a separate source plane.
        snapshot = config.snapshot_inventory
        if snapshot:
            for collection, kind, _ in _COLLECTIONS:
                for item in getattr(snapshot, collection, ()):
                    self._add(item, "Snapshot " + kind, "archived_object_evidence")
            for item in snapshot.other_objects:
                if item.source_attributes.get("native_type") == "URLObject":
                    self._add(item, "Snapshot URL object", "archived_object_evidence")
            # Snapshot references carry their own verified resolution status.
            for collection in ("network_groups", "port_object_groups"):
                for item in getattr(snapshot, collection):
                    owners = self.identities.get((item.source_plane, item.source_context, item.domain_id, item.source_id), ())
                    if len(owners) != 1:
                        continue
                    for ref in item.members or ():
                        if ref.source_attributes.get("status") != "RESOLVED" or not ref.source_id:
                            continue
                        targets = self.identities.get((item.source_plane, item.source_context, item.domain_id, ref.source_id), ())
                        if len(targets) == 1:
                            self.reverse[targets[0]].add(owners[0])
        for edge in derived.resolved_references:
            scope = (edge.get("source_plane"), edge.get("source_context"), edge.get("domain_id"))
            owners = self.identities.get((*scope, edge.get("owner_id")), ())
            targets = self.identities.get((*scope, edge.get("target_id")), ())
            device = edge.get("device_id")
            owners = [i for i in owners if self.documents[i].device in (None, device)]
            targets = [i for i in targets if self.documents[i].device in (None, device)]
            # Ambiguous identities and out-of-scope references never become usage links.
            if len(owners) == len(targets) == 1:
                self.reverse[targets[0]].add(owners[0])

    def _add(self, item, kind, section, parent=None):
        doc = _document(item, kind, section, parent)
        if ((self.device and doc.device and doc.device != self.device)
                or (self.domain and doc.scope[2] and doc.scope[2] != self.domain)):
            return
        i = len(self.documents)
        self.documents.append(doc)
        if doc.source_id:
            self.identities[(*doc.scope, doc.source_id)].append(i)
            self.section_ids[(section, doc.source_id)] += 1

    def search(self, text):
        query = parse_where_used_query(text)
        port_match = _QUERY_PORT.fullmatch(text.strip())
        matched = {}
        for i, doc in enumerate(self.documents):
            reason = None
            if query.mode != "name":
                reason = next((r for value in doc.ip_values if (r := query_matches_ip_text(query, value))), None)
            else:
                reason = next((r for value in (doc.name, *doc.values)
                               if (r := query_matches_name(query, value))), None)
                if not reason and _UUID.fullmatch(text.strip()) and doc.source_id and doc.source_id.casefold() == text.strip().casefold():
                    reason = "Exact source identifier"
                if not reason and port_match:
                    lo, hi = int(port_match[2]), int(port_match[3] or port_match[2])
                    protocol = (port_match[1] or "").casefold()
                    if any((not protocol or protocol == p) and lo <= end and start <= hi
                           for p, start, end in doc.ports) and lo <= hi <= 65535:
                        reason = "Port range overlap"
            if reason:
                matched[i] = reason
        pending = deque(matched)
        while pending:
            target = pending.popleft()
            for owner in sorted(self.reverse.get(target, ())):
                if owner not in matched:
                    matched[owner] = "Confirmed reference to " + (self.documents[target].name or "object")
                    pending.append(owner)
        if query.mode == "name":
            for i, doc in enumerate(self.documents):
                if i not in matched and any(query_matches_name(query, name) for name in doc.reference_names):
                    matched[i] = "Reference text (resolution unverified)"
        rows = []
        for i, reason in matched.items():
            doc = self.documents[i]
            if (doc.scope[0] == "fmc-backup" and doc.name.casefold().startswith(
                    ("fmc_inline_src_rule_", "fmc_inline_dst_rule_")) and self.reverse.get(i)):
                continue
            nav = doc.navigation()
            if nav and self.section_ids[(doc.section, doc.source_id)] != 1:
                nav = None
            display_values = list(doc.values or doc.reference_names)
            match_value = next((value for value in (*doc.values, *doc.ip_values, *doc.reference_names)
                                if (query_matches_ip_text(query, value) if query.mode != "name"
                                    else query_matches_name(query, value))), None)
            if not match_value and reason == "Port range overlap" and port_match:
                lo, hi = int(port_match[2]), int(port_match[3] or port_match[2])
                match_value = next((f"{p}/{start}" + (f"-{end}" if end != start else "")
                                    for p, start, end in doc.ports
                                    if (not port_match[1] or port_match[1].casefold() == p)
                                    and lo <= end and start <= hi), None)
            if match_value:
                display_values = list(dict.fromkeys([match_value, *display_values]))
            context = " · ".join(_safe_text(str(value)) for value in (doc.scope[1] or doc.scope[0], doc.scope[2], doc.device) if value)
            rows.append({"kind": doc.kind, "name": doc.name or _safe_text(doc.source_id or "Unnamed"),
                         "value": ", ".join(_safe_text(value) for value in display_values[:4]), "context": context,
                         "owner": doc.parent, "position": doc.position, "match_reason": reason,
                         "source": doc.scope[0],
                         "navigation": nav})
        rows.sort(key=lambda r: (r["kind"].casefold(), str(r["name"]).casefold(), str(r["context"])))
        category = {"key": "cisco_configuration", "label": "Cisco configuration", "count": len(rows),
                    "columns": ["kind", "name", "value", "owner", "position", "context", "source", "match_reason"],
                    "rows": rows}
        return {"vendor": "cisco_ftd", "query": query.raw, "query_type": query.mode,
                "resolved_objects": [], "total_matches": len(rows), "categories": [category]}
