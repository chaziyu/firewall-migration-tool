"""Open and compare explicitly selected running configurations in TSF sessions."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath

from fwmigrate.tsf.archive_storage import entry_path

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.errors import ValidationError
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.application.source.preview import SourcePreviewService
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity

MAX_IDENTITY_FILE = 20 * 1024 * 1024
MAX_IDENTITY_TOTAL = 64 * 1024 * 1024
MAX_DIFF_ROWS = 5000
MAX_CATALOG_ENTRIES = 1000

# Only explicitly listed typed fields may enter a comparison. Raw source and
# credential fields remain outside the report.
_ROUTING_FIELDS = frozenset((
    "name", "enable", "router_id", "local_as", "bfd_profile", "redistribution_rules",
    "peer_groups", "peers", "auth_profile", "peer_as", "peer_address", "local_interface",
    "local_ip", "hold_time", "import_rules", "export_rules", "prefix_matches", "prefix",
    "exact", "route_table", "action", "areas", "area_type", "ranges", "interfaces",
    "metric", "cost", "priority", "passive", "link_type", "advertise", "reject_default_route",
    "allow_redist_default_route", "new_path_type", "filter_type", "destinations",
))
_VPN_FIELDS = frozenset(("name", "address_family", "local", "remote", "protocol",
                         "protocol_number", "local_port", "remote_port"))


def _typed_value(value, allowed):
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, (list, tuple)):
        return [_typed_value(item, allowed) for item in value]
    if hasattr(type(value), "model_fields"):
        return {key: _typed_value(getattr(value, key), allowed)
                for key in sorted(allowed.intersection(type(value).model_fields))}
    return None


def _structured(value, allowed):
    return json.dumps(_typed_value(value, allowed), ensure_ascii=False, sort_keys=True) if value is not None else None


def _path(index, entry):
    root = Path(index.session_root).resolve()
    try:
        path = Path(entry_path(entry)).resolve()
    except OSError as exc:
        raise ValidationError('Indexed TSF file could not be read safely.') from exc
    if getattr(index, "cancelled", False) or not path.is_relative_to(root) or not path.is_file():
        raise ValidationError("The TSF source is unavailable.")
    return path


def _running_header(path: Path) -> bool:
    with path.open("rb") as stream:
        head = stream.read(8192)
    if b"<!DOCTYPE" in head.upper() or b"<!ENTITY" in head.upper():
        return False
    try:
        parser = ET.XMLPullParser(events=("start",))
        parser.feed(head)
        return next(parser.read_events())[1].tag == "config"
    except (ET.ParseError, StopIteration, ValueError):
        return False


def configuration_catalog(index, max_bytes: int) -> dict:
    candidates, excluded = [], []
    limited = False
    for entry in sorted(index.file_index.values(), key=lambda item: item.rel_path):
        name = PurePosixPath(entry.rel_path).name.casefold()
        if name == "mergesp.xml":
            if len(excluded) < MAX_CATALOG_ENTRIES:
                excluded.append(entry.rel_path)
            else:
                limited = True
        if name != "running-config.xml":
            continue
        if len(candidates) >= MAX_CATALOG_ENTRIES:
            limited = True
            continue
        reason = ""
        try:
            path = _path(index, entry)
            if path.stat().st_size > max_bytes:
                reason = "Exceeds the source size limit."
            elif not _running_header(path):
                reason = "The XML root could not be verified as config."
        except (OSError, ValidationError):
            reason = "Source unavailable."
        candidates.append({"path": entry.rel_path, "size": entry.size_bytes,
                           "eligible": not reason, "reason": reason})
    return {"candidates": candidates, "excluded": excluded, "limited": limited}


def _read_selected(index, selected: str, max_bytes: int) -> bytes:
    if not isinstance(selected, str) or len(selected) > 4096:
        raise ValidationError("Select a running configuration.")
    entry = index.file_index.get(selected)
    if entry is None or PurePosixPath(selected).name.casefold() != "running-config.xml":
        raise ValidationError("Select an indexed running configuration.")
    try:
        path = _path(index, entry)
        if not _running_header(path):
            raise ValidationError("The selected file is not a verified running configuration.")
        with path.open("rb") as stream:
            raw = stream.read(max_bytes + 1)
    except OSError as exc:
        raise ValidationError("The selected configuration is unavailable.") from exc
    if len(raw) > max_bytes or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValidationError("The selected configuration exceeds limits or contains an XML declaration.")
    return raw


def _analyze(index, selected, deps, owner):
    raw = _read_selected(index, selected, deps.max_source_bytes)
    return SourceIntakeService(deps).analyze(SourceInput(
        vendor="palo_alto", raw_bytes=raw, filename=PurePosixPath(selected).name,
        session_id=owner, use_cache=True, max_bytes=deps.max_source_bytes,
    ))


def open_configuration(index, selected, deps, owner) -> dict:
    entry = _analyze(index, selected, deps, owner)
    preview = SourcePreviewService(deps).build_preview(entry, defer_details=True)
    preview["tsf_origin"] = {"session_id": index.session_id, "path": selected}
    return preview


def _device_identity(index, selected, max_bytes):
    catalog = configuration_catalog(index, max_bytes)
    candidates = [c for c in catalog["candidates"] if c["eligible"]]
    evidence, serials = [], set()
    consumed = 0
    files_scanned = 0
    complete = not catalog["limited"]
    for entry in sorted(index.file_index.values(), key=lambda item: item.rel_path):
        name = entry.name.casefold()
        standalone = name in ("show_system_info.txt", "show-system-info.txt")
        if not standalone and not name.startswith("techsupport"):
            continue
        if files_scanned >= 100:
            complete = False
            break
        files_scanned += 1
        try:
            path = _path(index, entry)
            size = path.stat().st_size
            if size > MAX_IDENTITY_FILE or consumed + size > MAX_IDENTITY_TOTAL:
                complete = False
                continue
            consumed += size
            command = "show system info" if standalone else ""
            with path.open("rb") as stream:
                number = 0
                while raw := stream.readline(65537):
                    number += 1
                    if len(raw) > 65536:
                        complete = False
                        break
                    line = raw.decode("utf-8", "replace").strip()
                    if line.startswith("> "):
                        command = " ".join(line[2:].lower().split())
                        continue
                    if command != "show system info":
                        continue
                    match = re.fullmatch(r"serial(?:-number)?\s*:\s*([A-Za-z0-9-]{8,32})", line, re.I)
                    if match:
                        if len(serials) < 2:
                            serials.add(match[1].upper())
                        if len(evidence) < 20:
                            evidence.append({"source": entry.rel_path, "line": number})
        except (OSError, ValidationError):
            complete = False
    verified = complete and len(candidates) == 1 and candidates[0]["path"] == selected and len(serials) == 1
    return (next(iter(serials)) if verified else None), evidence


def _scope(record):
    scope = getattr(record, "scope", None)
    return pan_scope_identity(scope) if scope else "Unscoped"


def _routes(config):
    rows = []
    for router in (*config.routing.virtual_routers, *config.routing.logical_routers):
        scope = _scope(router)
        tables = [(None, router.static_routes or ())] if hasattr(router, "static_routes") else [
            (vrf.name, vrf.static_routes or ()) for vrf in router.vrfs or ()]
        for vrf, routes in tables:
            for route in routes:
                key = f"[{scope}] {router.name or '(unnamed)'}/{vrf or '-'}: {route.name or '(unnamed)'}"
                row = {"_key": key, "_scope": scope, "_type": "Static route"}
                for field in ("address_family", "destination", "interface", "nexthop_type", "nexthop_ip_address",
                              "nexthop", "metric", "admin_distance", "route_table", "bfd_profile"):
                    row[field] = getattr(route, field, None)
                rows.append(row)
    return rows


def _compare_configs(before, after):
    from fwmigrate.analysis.configuration.diff import (
        _diff_records, _finalize_diff, _pa_nat_rows, _pa_sec_rows,
    )

    def rules(config, records, projection, kind):
        rows = projection(config)
        for row, record in zip(rows, records):
            scope = _scope(record)
            position = record.rulebase_position or "unspecified"
            row.update({"_key": f"[{scope}/{position}] {record.name or '(unnamed)'}",
                        "_scope": scope, "_type": kind, "_order_group": f"{scope}/{position}"})
        return rows

    def compare(left, right, ordered=False):
        return _diff_records(left, right, lambda row: row["_key"], None, [], ordered=ordered)

    domains = {}
    from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
    for label, attr, projection in (("Security Policies", "security_rules", _pa_sec_rows),
                                    ("NAT Policies", "nat_rules", _pa_nat_rows)):
        domains[label] = compare(rules(before, get_panos_collection(before, attr), projection, "Rule"),
                                 rules(after, get_panos_collection(after, attr), projection, "Rule"), True)
    specs = {
        "Objects & Groups": (
            ("addresses", "Address", ("ip_netmask", "ip_range", "ip_wildcard", "fqdn", "description", "tags")),
            ("address_groups", "Address group", ("static_members", "dynamic_filter", "description", "tags")),
            ("services", "Service", ("tcp.port", "udp.port", "sctp.port", "description", "tags")),
            ("service_groups", "Service group", ("members", "description", "tags", "disable_override")),
        ),
        "Interfaces": (
            ("interfaces", "Interface", ("interface_family", "mode", "ipv4_addresses", "ipv6_addresses", "management_profile",
                                          "link_state", "aggregate_group", "mtu", "speed", "duplex", "vlan", "netflow_profile")),
            ("interface_units", "Interface unit", ("parent", "interface_family", "tag", "ipv4_addresses", "ipv6_addresses",
                                                   "management_profile", "netflow_profile")),
        ),
        "VPN": (
            ("ike_gateways", "IKE gateway", ("local_interface", "local_ip", "peer_address_type", "peer_address", "ike_version",
                "authentication_method", "ikev1_crypto_profile", "ikev2_crypto_profile", "disabled", "local_id",
                "local_id_type", "peer_id", "peer_id_type", "nat_traversal", "passive_mode")),
            ("ipsec_tunnels", "IPsec tunnel", ("tunnel_interface", "ike_gateways", "ipsec_crypto_profile", "disabled",
                "tunnel_monitor", "tunnel_monitor_destination_ip", "tunnel_monitor_profile", "proxy_ids")),
            ("ike_crypto_profiles", "IKE crypto profile", ("encryption_algorithms", "authentication_algorithms",
                "dh_groups", "lifetime_value", "lifetime_unit")),
            ("ipsec_crypto_profiles", "IPsec crypto profile", ("protocol", "protocols", "esp_encryption",
                "esp_authentication", "ah_authentication", "dh_group", "lifetime_value", "lifetime_unit")),
        ),
    }

    def named_rows(config, specs):
        rows = []
        for attr, kind, fields in specs:
            for record in get_panos_collection(config, attr) or ():
                scope = _scope(record)
                parent = f"{record.parent}/" if kind == "Interface unit" and record.parent else ""
                row = {"_key": f"[{scope}] {kind}: {parent}{record.name or '(unnamed)'}", "_scope": scope, "_type": kind}
                for field in fields:
                    value = record
                    for part in field.split("."):
                        value = getattr(value, part, None)
                    if field == "ipv6_addresses":
                        value = [(item.address, item.enable) for item in value or ()]
                    elif field == "proxy_ids":
                        value = _structured(value, _VPN_FIELDS)
                    if isinstance(value, list) and field in ("tags", "members", "static_members"):
                        value = sorted(value)
                    row[field] = str(value) if value is not None else None
                rows.append(row)
        return rows

    for label, spec in specs.items():
        domains[label] = compare(named_rows(before, spec), named_rows(after, spec))
    domains["Static Routes"] = compare(_routes(before), _routes(after))

    def router_rows(config):
        rows = []
        for kind, routers in (("Virtual router", config.routing.virtual_routers), ("Logical router", config.routing.logical_routers)):
            for router in routers:
                scope = _scope(router)
                row = {"_key": f"[{scope}] {kind}: {router.name or '(unnamed)'}",
                       "_scope": scope, "_type": kind}
                for field in ("interfaces", "bgp", "ospf", "ospfv3", "rip", "redistribution_profiles", "vrfs"):
                    row[field] = _structured(getattr(router, field, None), _ROUTING_FIELDS)
                rows.append(row)
        return rows

    domains["Routing"] = compare(router_rows(before), router_rows(after))
    return _finalize_diff("palo_alto", domains, "Baseline", "Comparison")


def compare_configurations(first, first_path, second, second_path, deps, owner):
    before = _analyze(first, first_path, deps, owner).analysis.config
    after = _analyze(second, second_path, deps, owner).analysis.config
    a, a_refs = _device_identity(first, first_path, deps.max_source_bytes)
    b, b_refs = _device_identity(second, second_path, deps.max_source_bytes)
    identity = "unverified" if not a or not b else "same" if a == b else "different"
    result = _compare_configs(before, after)
    remaining = MAX_DIFF_ROWS
    for domain in result["domains"]:
        domain["rows"] = domain["rows"][:remaining]
        remaining -= len(domain["rows"])
    return {"success": True, "identity": identity, "identity_evidence": {"baseline": a_refs, "comparison": b_refs},
            "baseline": {"session_id": first.session_id, "path": first_path},
            "comparison": {"session_id": second.session_id, "path": second_path},
            "result": result, "limited": result["summary"]["total"] > MAX_DIFF_ROWS}
