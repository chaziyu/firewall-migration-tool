"""Fail-closed FortiOS 7.4.6 Central NAT target comparison for Check Point migrations."""

from dataclasses import replace

from ..models import CPFGFinding
from ..plan_dependencies import ordered_items


def _tokens(key, value):
    if isinstance(value, (list, tuple)):
        return tuple(str(v) for v in value)
    if key in {"subnet", "ip", "dst", "start", "end"}:
        return tuple(str(value).split())
    return (str(value),)


def classify_target_reuse(plan, evidence, options):
    records = evidence["records"]
    vdom = options.target_vdom
    mode_records = [r for r in records if r.source_path == "system settings" and r.vdom == vdom]
    profile_errors: list[str] = []
    if len(mode_records) != 1 or mode_records[0].values.get("central-nat") != "enable":
        profile_errors.append("Destination target snapshot must explicitly verify Central NAT mode is enabled.")
    if evidence["validation_errors"]:
        profile_errors.append("Destination FortiGate snapshot contains validation errors.")

    traffic_present = any(r.object_name is not None and (r.vdom == vdom or r.cli_scope == "global")
                          and r.source_path in {"firewall policy", "firewall central-snat-map", "firewall vip"}
                          for r in records)
    completed = {}
    for row in ordered_items(plan):
        blockers = list(row.blockers)
        blockers.extend(profile_errors)
        if traffic_present and row.family in {'policy', 'nat', 'vip', 'ip_pool'}:
            blockers.append('TARGET_TRAFFIC_TABLE_NOT_EMPTY')
        disposition = row.target_disposition
        relevant = [
            r
            for r in records
            if r.source_path == row.section and (r.vdom == row.target_vdom or r.cli_scope == "global")
        ]
        matches = [r for r in relevant if r.object_name == row.target_name]

        namespace = {"firewall address": {"firewall addrgrp", "firewall vip"}, "firewall addrgrp": {"firewall address", "firewall vip"},
                     "firewall service custom": {"firewall service group"}, "firewall service group": {"firewall service custom"}}.get(row.section, set())
        if any(r.source_path in namespace and r.object_name and r.object_name.casefold() == row.target_name.casefold()
               and (r.vdom == row.target_vdom or r.cli_scope == "global") for r in records):
            blockers.append("TARGET_OBJECT_NAMESPACE_CONFLICT")
        if len(matches) > 1 or any((r.cli_scope, r.vdom, r.source_path, r.object_name) in evidence["duplicates"] for r in matches):
            blockers.append("TARGET_OBJECT_AMBIGUOUS")
        elif matches:
            rec = matches[0]
            settings_dict = dict(row.settings)
            equal = all(k in rec.values and _tokens(k, rec.values[k]) == v for k, v in settings_dict.items())
            bounded_service = row.family == "service" and (
                settings_dict.get("protocol") == ("ICMP",) or any(":" in token for field in ("tcp-portrange", "udp-portrange")
                for token in settings_dict.get(field, ())))
            if row.source_kind in {"CPGroupWithExclusion", "CPGroupWithExclusionMember", "CPOrderedLayerAddress"} or bounded_service:
                # Reject extra restrictions or exclusion semantics rather than
                # reusing a target object based only on matching member/IP text.
                extras = set(rec.values) - set(settings_dict) - {"comment", "uuid", "color"}
                if extras:
                    equal = False
            if equal:
                disposition = "REUSE"
            else:
                blockers.append("TARGET_OBJECT_CONFLICT")
        elif row.family in {"policy", "nat", "vip", "static_route"} and any(r.object_name is not None for r in relevant):
            blockers.append("TARGET_TRAFFIC_TABLE_NOT_EMPTY")

        completed[row.key] = replace(
            row,
            blockers=tuple(dict.fromkeys(blockers)),
            target_disposition=disposition,
        )

    findings = [
        *plan.findings,
        CPFGFinding(
            code="DESTINATION_SNAPSHOT_COMPARED",
            severity="info",
            message="Target FortiOS 7.4.6 Central NAT snapshot compared for object reuse and empty traffic tables.",
            blocking=False,
        ),
    ]
    return replace(plan, items=tuple(completed[r.key] for r in plan.items), findings=tuple(findings))
