"""Retain scoped gateway settings as unverified source evidence."""

from collections import Counter
import ipaddress
import re

from fwmigrate.collection.contracts import CollectionError

_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_HOST = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.?")
_SERVICE_FIELDS = ("dnsprimary", "dnssecondary", "dnstertiary", "dnssuffix", "ntpserver",
                   "ntpserversecondary", "ntpserveron", "ntpversion", "ntpversionsecondary",
                   "proxyserveraddress", "proxyserverport")


def gateway_settings_evidence(active):
    if not any(active.get(t) for t in ("checkpointgateway_data", "checkpointgateway_blades_data",
                                      "networkservices_data", "jt_check_point_gateway_gateway_interface_data")):
        return {}, Counter()
    counts = Counter()
    rows = active.get("checkpointgateway_data", ())
    keys = Counter((r.get("domainid"), r.get("objid")) for r in rows)
    evidence = {}

    def valid_key(key):
        return all(isinstance(v, str) and _UUID.fullmatch(v) for v in key) and keys[key] == 1

    def fields(row, names):
        values, unparsed = {}, []
        for name in names:
            value = row.get(name)
            if value is None:
                continue
            valid = False
            if isinstance(value, str):
                if name in {"ipaddress", "netmask"}:
                    try:
                        valid = bool(ipaddress.ip_address(value))
                    except ValueError:
                        pass
                elif name in {"dnsprimary", "dnssecondary", "dnstertiary", "dnssuffix", "ntpserver",
                              "ntpserversecondary", "proxyserveraddress"}:
                    try:
                        valid = bool(ipaddress.ip_address(value)) or bool(_HOST.fullmatch(value))
                    except ValueError:
                        valid = bool(_HOST.fullmatch(value))
                elif name == "version":
                    valid = bool(re.fullmatch(r"[Rr]?[0-9]{1,3}(?:\.[0-9]{1,5}){0,3}(?:[A-Za-z][0-9]{0,5})?", value))
                elif name == "itfname":
                    valid = bool(re.fullmatch(r"[A-Za-z0-9_.:/-]{1,80}", value))
                elif name == "networkclass":
                    valid = bool(re.fullmatch(r"(?:-?[0-9]{1,12}|[A-Za-z_]{1,32})", value))
                else:
                    valid = bool(re.fullmatch(r"(?:[tf]|-?[0-9]{1,12})", value))
            if valid:
                values[name] = value
            else:
                unparsed.append(name)
        return {"fields": values, "unparsed-fields": unparsed}

    for row in rows:
        key = (row.get("domainid"), row.get("objid"))
        if not valid_key(key):
            counts["unmatched_or_ambiguous_rows"] += 1
            continue
        evidence[key] = {"gateway": fields(row, ("ipaddress", "version", "connectionstate")),
                         "blade-uids": [], "network-services": [], "interfaces": [],
                         "semantics": "scoped-source-settings-not-live-state"}
        counts["gateway_rows"] += 1
    for row in active.get("checkpointgateway_blades_data", ()):
        key = (row.get("domainid"), row.get("checkpointgateway_objid"))
        blade = row.get("blades")
        if key not in evidence or not isinstance(blade, str) or not _UUID.fullmatch(blade):
            counts["unresolved_blade_links"] += 1
            continue
        if len(evidence[key]["blade-uids"]) >= 2048 or counts["blade_links"] >= 100_000:
            raise CollectionError("Check Point gateway blade references exceed the record limit.")
        evidence[key]["blade-uids"].append(blade)
        counts["blade_links"] += 1
    for row in active.get("networkservices_data", ()):
        key = (row.get("domainid"), row.get("gatewayowner"))
        if key not in evidence:
            counts["unresolved_network_services"] += 1
            continue
        if len(evidence[key]["network-services"]) >= 2048 or counts["network_service_rows"] >= 100_000:
            raise CollectionError("Check Point gateway network services exceed the record limit.")
        evidence[key]["network-services"].append(fields(row, _SERVICE_FIELDS))
        counts["network_service_rows"] += 1
    interfaces = active.get("gatewayinterface_data", ())
    interface_keys = Counter((r.get("domainid"), r.get("objid")) for r in interfaces)
    interface_rows = {(r.get("domainid"), r.get("objid")): r for r in interfaces
                      if interface_keys[(r.get("domainid"), r.get("objid"))] == 1}
    for link in active.get("jt_check_point_gateway_gateway_interface_data", ()):
        domain = link.get("domainid")
        key = (domain, link.get("checkpointgateway_objid"))
        uid = link.get("interfaces_objid")
        row = interface_rows.get((domain, uid))
        if key not in evidence or not row or not isinstance(uid, str) or not _UUID.fullmatch(uid):
            counts["unresolved_interface_links"] += 1
            continue
        if len(evidence[key]["interfaces"]) >= 2048 or counts["interface_links"] >= 100_000:
            raise CollectionError("Check Point gateway interface references exceed the record limit.")
        item = fields(row, ("ipaddress", "netmask", "itfname", "networkclass"))
        evidence[key]["interfaces"].append({"uid": uid, **item})
        counts["interface_links"] += 1
    return evidence, counts
