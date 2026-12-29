"""Retain scoped CPM port-index links as source evidence, not effective ports."""

from collections import Counter, defaultdict
import re

from fwmigrate.collection.contracts import CollectionError

_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")


def service_port_evidence(active):
    """Join explicit index/port links only when all scoped identities agree."""
    counts = Counter()
    if not active.get("jt_db_index_port_port_set_data"):
        return {}, counts

    def unique_rows(table):
        rows = active.get(table, ())
        keys = Counter((r.get("domainid"), r.get("objid")) for r in rows)
        return {(r["domainid"], r["objid"]): r for r in rows
                if r.get("domainid") and r.get("objid")
                and keys[(r["domainid"], r["objid"])] == 1}

    indexes = unique_rows("dbindexport_data")
    ports = unique_rows("port_data")
    objects = unique_rows("dleobjectderef_data")
    evidence = defaultdict(list)
    for link in active.get("jt_db_index_port_port_set_data", ()):
        domain = link.get("domainid")
        owner = link.get("dbindexport_objid")
        port_id = link.get("portset_objid")
        if not all(isinstance(value, str) and _UUID.fullmatch(value) for value in (domain, owner, port_id)):
            counts["unresolved_or_conflicting_links"] += 1
            continue
        index = indexes.get((domain, owner))
        port = ports.get((domain, port_id))
        obj = objects.get((domain, owner))
        if not index or not port or not obj or port.get("ownerid") != owner:
            counts["unresolved_or_conflicting_links"] += 1
            continue
        source_class = obj.get("cpmitype")
        if (obj.get("cpmitable") != "services" or not isinstance(source_class, str)
                or not re.fullmatch(r"[A-Za-z0-9_]{1,80}", source_class)
                or index.get("cpmitype") != source_class):
            counts["class_unverified_links"] += 1
            continue
        start, end = port.get("startport"), port.get("endport")
        if (not isinstance(start, str) or not isinstance(end, str)
                or not re.fullmatch(r"-?[0-9]{1,12}", start) or not re.fullmatch(r"-?[0-9]{1,12}", end)):
            counts["invalid_range_links"] += 1
            continue
        port_range = 0 <= int(start) <= int(end) <= 65535
        key = (domain, owner)
        if len(evidence[key]) >= 2048 or counts["linked_occurrences"] >= 100_000:
            raise CollectionError("Check Point service port evidence exceeds the record limit.")
        evidence[key].append({"port-row-id": port_id, "start": start, "end": end,
                              "source-class": source_class,
                              "value-shape": "port-range-shape" if port_range else "unverified-numeric-range"})
        counts["linked_occurrences"] += 1
        if not port_range:
            counts["non_port_numeric_ranges"] += 1
    return evidence, counts
