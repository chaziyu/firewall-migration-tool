"""Exact PAN-OS 11.1 object reuse and empty-rulebase checks for Check Point migrations."""

from dataclasses import replace
from collections import Counter
from ipaddress import ip_network

from ..models import CPPANFinding
from ..plan_dependencies import ordered_items


def _match_address(existing, settings: dict) -> bool:
    if "ip-netmask" in settings and getattr(existing, "ip_netmask", None):
        try:
            return str(ip_network(settings["ip-netmask"], strict=False)) == str(
                ip_network(existing.ip_netmask, strict=False)
            )
        except ValueError:
            return False
    if "ip-range" in settings and getattr(existing, "ip_range", None):
        return str(settings["ip-range"]).strip() == str(existing.ip_range).strip()
    if "fqdn" in settings and getattr(existing, "fqdn", None):
        return str(settings["fqdn"]).strip().casefold() == str(existing.fqdn).strip().casefold()
    return False


def _match_service(existing, settings: dict) -> bool:
    proto = settings.get("protocol")
    port = settings.get("port")
    branch = getattr(existing, proto, None) if proto in {"tcp", "udp"} else None
    if branch is None:
        return False
    if getattr(existing, "raw_extra", None) or getattr(branch, "raw_extra", None):
        return False
    return (str(getattr(branch, "port", "") or "").strip() == str(port or "").strip()
            and str(getattr(branch, "source_port", "") or "").strip() == str(settings.get("source-port") or "").strip())


def classify_target_reuse(plan, evidence):
    addr_by_name = {(getattr(o, "name", "") or "").casefold(): o for o in evidence["addresses"] if getattr(o, "name", None)}
    grp_by_name = {(getattr(o, "name", "") or "").casefold(): o for o in evidence["address_groups"] if getattr(o, "name", None)}
    svc_by_name = {(getattr(o, "name", "") or "").casefold(): o for o in evidence["services"] if getattr(o, "name", None)}
    svcgrp_by_name = {(getattr(o, "name", "") or "").casefold(): o for o in evidence["service_groups"] if getattr(o, "name", None)}

    namespace_names = {
        "address": Counter(o.name.casefold() for group in ("addresses", "address_groups") for o in evidence[group] if o.name),
        "service": Counter(o.name.casefold() for group in ("services", "service_groups") for o in evidence[group] if o.name),
    }
    has_existing_rules = bool(evidence["security_rules"])
    has_existing_nat = bool(evidence["nat_rules"])

    completed = {}
    for row in ordered_items(plan):
        blockers = list(row.blockers)
        settings = dict(row.settings)
        disposition = row.target_disposition
        name_key = row.target_name.casefold()

        namespace = {"address_group": "address", "service_group": "service"}.get(row.family, row.family)
        if namespace in namespace_names and namespace_names[namespace][name_key] > 1:
            blockers.append("TARGET_OBJECT_AMBIGUOUS")
        elif (row.family == 'address' and name_key in grp_by_name or row.family == 'address_group' and name_key in addr_by_name
                or row.family == 'service' and name_key in svcgrp_by_name or row.family == 'service_group' and name_key in svc_by_name):
            blockers.append('TARGET_OBJECT_NAMESPACE_CONFLICT')
        elif row.family == "address" and name_key in addr_by_name:
            existing = addr_by_name[name_key]
            if row.source_kind in {"CPGroupWithExclusionMember", "CPOrderedLayerAddress"} and (getattr(existing, "raw_extra", None)
                    or sum(bool(getattr(existing, field, None)) for field in ("ip_netmask", "ip_range", "fqdn", "ip_wildcard")) != 1):
                blockers.append("TARGET_OBJECT_CONFLICT")
            elif _match_address(existing, settings):
                disposition = "REUSE"
            else:
                blockers.append("TARGET_OBJECT_CONFLICT")
        elif row.family == "address_group" and name_key in grp_by_name:
            existing_members = set(getattr(grp_by_name[name_key], "static_members", ()) or ())
            if (existing_members == set(settings.get("static", ())) and
                    not getattr(grp_by_name[name_key], "dynamic_filter", None) and
                    not (row.source_kind == "CPGroupWithExclusion" and getattr(grp_by_name[name_key], "raw_extra", None))):
                disposition = "REUSE"
            else:
                blockers.append("TARGET_OBJECT_CONFLICT")
        elif row.family == "service" and name_key in svc_by_name:
            if _match_service(svc_by_name[name_key], settings):
                disposition = "REUSE"
            else:
                blockers.append("TARGET_OBJECT_CONFLICT")
        elif row.family == "service_group" and name_key in svcgrp_by_name:
            existing_members = set(getattr(svcgrp_by_name[name_key], "members", ()) or ())
            if existing_members == set(settings.get("members", ())):
                disposition = "REUSE"
            else:
                blockers.append("TARGET_OBJECT_CONFLICT")
        elif row.family in {"policy", "nat"}:
            if has_existing_rules:
                blockers.append("TARGET_SECURITY_RULEBASE_NOT_EMPTY")
            if has_existing_nat:
                blockers.append("TARGET_NAT_RULEBASE_NOT_EMPTY")

        completed[row.key] = replace(
            row,
            blockers=tuple(dict.fromkeys(blockers)),
            target_disposition=disposition,
        )

    findings = [
        *plan.findings,
        CPPANFinding(
            code="DESTINATION_SNAPSHOT_COMPARED",
            severity="info",
            message="Target PAN-OS 11.1 XML snapshot compared for object reuse and rulebase readiness.",
            blocking=False,
        ),
    ]
    return replace(plan, items=tuple(completed[r.key] for r in plan.items), findings=tuple(findings))
