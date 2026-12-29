"""Scoped normalized CPM object fields retained as candidate evidence."""

from collections import Counter, defaultdict
import ipaddress
import re

from fwmigrate.collection.contracts import CollectionError

_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_TABLES = {
    "host_data": ("host", ("ipaddress",)),
    "network_data": ("network", ("networkaddress", "netmask", "broadcastaddress")),
    "networkgroup_data": ("group", ()),
    "tcpservice_data": ("tcp", ("protocol", "ports_first", "ports_last", "sourceports_first", "sourceports_last",
                                "includeinany", "timeout", "enableaggressiveaging", "aggressiveaging_aggressiveag",
                                "aggressiveaging_usedefaultag", "delayedsyncvalue", "enabletcpresource",
                                "etmenabled", "inspectstreaming", "synconcluster", "unifiedstreaming", "usedelayedsync")),
    "udpservice_data": ("udp", ("protocol", "ports_first", "ports_last", "sourceports_first", "sourceports_last",
                                "includeinany", "timeout", "enableaggressiveaging", "aggressiveaging_aggressiveag",
                                "aggressiveaging_usedefaultag", "deleteonreply", "enablereplies",
                                "enablerepliesfromanyport", "etmenabled", "synconcluster")),
}
_ADDRESS_FIELDS = {"ipaddress", "networkaddress", "netmask", "broadcastaddress"}


def normalized_object_evidence(active):
    """Keep exact scoped matches without changing the primary object definition."""
    if not any(active.get(table) for table in (*_TABLES, "networkgroup_members_data")):
        return {}, Counter()
    counts = Counter()
    objects = defaultdict(list)
    for row in active.get("dleobjectderef_data", ()):
        objects[(row.get("domainid"), row.get("objid"))].append(row)
    evidence = {}
    for table, (source_class, fields) in _TABLES.items():
        rows = active.get(table, ())
        keys = Counter((r.get("domainid"), r.get("objid")) for r in rows)
        for row in rows:
            key = (row.get("domainid"), row.get("objid"))
            matches = objects.get(key, ())
            if (not all(isinstance(v, str) and _UUID.fullmatch(v) for v in key)
                    or keys[key] != 1 or len(matches) != 1
                    or matches[0].get("cpmitype") != source_class
                    or matches[0].get("cpmitable") != ("services" if source_class in {"tcp", "udp"} else "network_objects")):
                counts["unmatched_or_ambiguous_rows"] += 1
                continue
            values, unparsed = {}, []
            for field in fields:
                value = row.get(field)
                if value is None:
                    continue
                if field in _ADDRESS_FIELDS:
                    try:
                        valid = isinstance(value, str) and bool(ipaddress.ip_address(value))
                    except ValueError:
                        valid = False
                else:
                    valid = isinstance(value, str) and bool(
                        re.fullmatch(r"(?:[tf]|-?[0-9]{1,12})", value) or _UUID.fullmatch(value)
                        or field == "protocol" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", value))
                if valid:
                    values[field] = value
                else:
                    unparsed.append(field)
            evidence[key] = {"source-table": table, "fields": values, "unparsed-fields": unparsed,
                             "semantics": "scoped-source-fields-not-effective-definition"}
            counts["matched_rows"] += 1
    for row in active.get("networkgroup_members_data", ()):
        key = (row.get("domainid"), row.get("networkgroup_objid"))
        member = row.get("members")
        if (key not in evidence or evidence[key]["source-table"] != "networkgroup_data"
                or not isinstance(member, str) or not _UUID.fullmatch(member)):
            counts["unresolved_member_links"] += 1
            continue
        members = evidence[key].setdefault("member-uids", [])
        if len(members) >= 2048 or counts["member_occurrences"] >= 100_000:
            raise CollectionError("Check Point normalized group references exceed the record limit.")
        members.append(member)
        counts["member_occurrences"] += 1
    return evidence, counts


def fill_missing_object_fields(obj, evidence, *, allow_members=True):
    """Use validated, scoped normalized fields only when FWSET lacks a value.

    The original normalized evidence remains attached to the object. Conflicting
    values are never reconciled here.
    """
    fields = evidence.get("fields", {})
    supplied = {}
    kind = obj.get("type")
    if kind == "host" and not obj.get("ipv4-address"):
        value = fields.get("ipaddress")
        try:
            if isinstance(value, str) and ipaddress.ip_address(value).version == 4:
                obj["ipv4-address"] = value
                supplied["ipv4-address"] = "host_data.ipaddress"
        except ValueError:
            pass
    elif kind == "network":
        address, mask = fields.get("networkaddress"), fields.get("netmask")
        try:
            if not isinstance(address, str) or not isinstance(mask, str):
                return
            network = ipaddress.IPv4Network((address, mask), strict=False)
        except (ValueError, TypeError):
            return
        if str(network.netmask) != mask:
            return
        # Do not combine a mask with a conflicting FWSET address or vice versa.
        if obj.get("subnet4") and obj["subnet4"] != address:
            return
        if obj.get("mask-length4") is not None and obj["mask-length4"] != network.prefixlen:
            return
        if not obj.get("subnet4"):
            obj["subnet4"] = address
            supplied["subnet4"] = "network_data.networkaddress"
        if obj.get("mask-length4") is None:
            obj["mask-length4"] = network.prefixlen
            supplied["mask-length4"] = "network_data.netmask"
    elif kind in {"service-tcp", "service-udp"}:
        for first, last, target in (("ports_first", "ports_last", "port"),
                                   ("sourceports_first", "sourceports_last", "source-port")):
            if obj.get(target) is not None:
                continue
            start, end = fields.get(first), fields.get(last)
            if not all(isinstance(v, str) and re.fullmatch(r"[0-9]{1,5}", v) for v in (start, end)):
                continue
            # Zero-only ranges can be native sentinels. Their meaning is unverified.
            if not 0 <= int(start) <= int(end) <= 65535 or int(end) == 0:
                continue
            obj[target] = start if int(start) == int(end) else f"{start}-{end}"
            supplied[target] = evidence.get("source-table", "") + "." + first
    elif kind == "group" and allow_members and not obj.get("members") and evidence.get("member-candidates"):
        obj["members"] = evidence["member-candidates"]
        supplied["members"] = "networkgroup_members_data.members"
    if supplied:
        obj["backup-field-sources"] = supplied
