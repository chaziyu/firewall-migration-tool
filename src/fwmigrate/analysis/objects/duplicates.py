"""Potential address duplicate detection that preserves scope and metadata."""

from collections import defaultdict
from typing import Any, Iterable


def find_potential_duplicates(objects: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = list(objects)
    findings: list[dict[str, Any]] = []
    by_name: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    by_space: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        scope = row.get("scope_id", row.get("vdom"))
        namespace = row.get("source_section", row.get("namespace", "address"))
        if row.get("name"):
            by_name[(scope, namespace, row["name"])].append(row)
        interval = static_interval(row)
        if interval:
            family, start, end = interval
            by_space[(scope, family, start, end)].append(row)

    for (scope, namespace, name), members in by_name.items():
        if len(members) < 2:
            continue
        findings.append({
            "duplicate_kind": "duplicate_name",
            "scope_id": scope,
            "namespace": namespace,
            "name": name,
            "object_ids": [row.get("object_id") for row in members],
            "interpretation": "possible_conflict_review_required",
        })
    for (scope, family, start, end), members in by_space.items():
        if len(members) < 2:
            continue
        kinds = {row.get("address_kind") for row in members}
        duplicate_kind = "same_static_definition" if len(kinds) == 1 else "equivalent_address_set"
        findings.append({
            "duplicate_kind": duplicate_kind,
            "scope_id": scope,
            "family": family,
            "start": start,
            "end": end,
            "object_ids": [row.get("object_id") for row in members],
            "names": [row.get("name") for row in members],
            "interpretation": "potential_redundancy_review_required",
        })
    return findings


def static_interval(row: dict[str, Any]) -> tuple[int, int, int] | None:
    """Return (IP version, inclusive start, inclusive end) for supported static kinds."""
    if "_interval" in row:
        return row["_interval"]
    kind = row.get("address_kind")
    value = row.get("normalized_value")
    if kind not in {"ip_host", "ip_subnet", "ip_range"} or not isinstance(value, str) or not value:
        return None
    from ipaddress import ip_address, ip_network

    try:
        if kind == "ip_range":
            start_raw, end_raw = value.split("-", 1)
            start, end = ip_address(start_raw), ip_address(end_raw)
            if start.version != end.version or int(start) > int(end):
                return None
            return start.version, int(start), int(end)
        network = ip_network(value, strict=False)
        return network.version, int(network.network_address), int(network.broadcast_address)
    except ValueError:
        return None


def duplicate_hygiene_findings(objects: Iterable[dict[str, Any]]) -> list[dict[str, str]]:
    """Informational, scoped review candidates; never proof of redundancy."""
    rows = list(objects)
    by_id = {row["object_id"]: row for row in rows}
    results = []
    for group in find_potential_duplicates(rows):
        members = [by_id[oid] for oid in group["object_ids"]]
        names = ", ".join(str(row.get("name") or "") for row in members)
        values = ", ".join(dict.fromkeys(str(row.get("normalized_value") or row.get("value") or "Not reported") for row in members))
        finding = ("Duplicate address name" if group["duplicate_kind"] == "duplicate_name"
                   else "Equivalent static address range")
        results.append({
            "finding": finding,
            "target": names,
            "details": f"{group['scope_id']} · {values}. Review references, interface bindings and metadata before changes.",
            "severity": "Info",
            "tone": "info",
        })
    return results
