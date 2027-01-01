"""Project an approved migration result into the existing report contract."""

from collections import Counter
from dataclasses import asdict, replace

from . import cli_paths
from .serialization import _serialize
from ..plan_dependencies import target_identity as _key, item_key
from ..models import PANMigrationStatus
from ..target.plan_validation import PANRenderDisposition


def consolidate_diagnostics(items, diagnostics):
    """Compact identical provider findings while preserving affected item keys."""
    by_source = {}
    for item in items:
        by_source.setdefault((item.family, item.source_scope, item.source_name), []).append(item.key)
    groups = {}
    result = []
    vpn_groups = {}
    vpn_items = {item.key: item for item in items if item.family == "vpn"}
    for finding in diagnostics:
        if (finding.family == "vpn" and finding.code.startswith("VPN_")
                and len(finding.dependencies) == 1 and finding.dependencies[0] in vpn_items
                and not finding.target_kind and not finding.target_name):
            key = (finding.dependencies[0], finding.source_scope, finding.severity, finding.code, finding.message)
            vpn_groups.setdefault(key, []).append(finding)
            continue
        keys = by_source.get((finding.family, finding.source_scope, finding.source_name), ())
        if (len(keys) != 1 or finding.dependencies or finding.target_kind or finding.target_name
                or not finding.source_name):
            result.append(finding)
            continue
        group = (finding.family, finding.source_scope, finding.severity, finding.code, finding.message)
        groups.setdefault(group, []).append((finding, keys[0]))
    for members in groups.values():
        keys = tuple(dict.fromkeys(key for _, key in members))
        if len(keys) < 2:
            result.extend(finding for finding, _ in members)
        else:
            result.append(replace(members[0][0], source_name="", dependencies=keys))
    for key, members in vpn_groups.items():
        parent = vpn_items[key[0]]
        result.append(replace(members[0], source_name=parent.source_name))
    return tuple(result)


def _exclusion_category(item, disposition, blockers, validation):
    """Explain exclusion without changing rendering eligibility."""
    if disposition is not PANRenderDisposition.BLOCK:
        return 'INCLUDED'
    if item.source_object_type == 'static_route' and item.disabled:
        return 'DISABLED_SOURCE'
    if any(fragment in warning for warning in item.warnings for fragment in (
            'explicit source IPv4 address could not be parsed safely',
            'could not be parsed as a static IPv4 address',
            'address subnet is not a valid explicit IPv4 subnet')):
        return 'SOURCE_DATA'
    if any(code in blockers for code in ('TARGET_SCOPE_CONFLICT', 'TARGET_MAPPING_CONFLICT',
            'TARGET_NAME_CONFLICT', 'TARGET_OBJECT_AMBIGUOUS', 'TARGET_RULE_PLACEMENT_UNVERIFIED')):
        return 'TARGET_CONFLICT'
    if item.status is not PANMigrationStatus.SUPPORTED:
        mapping_warnings = [warning for warning in item.warnings if warning.startswith((
            'missing target ', 'missing Palo Alto ', 'missing mapped target '))]
        if mapping_warnings and len(mapping_warnings) == len(item.warnings):
            return 'PREREQUISITE'
        return 'UNSUPPORTED'
    if 'DEPENDENCY_BLOCKED' in blockers or validation is not None and _key(item) not in validation.renderable_item_keys:
        return 'PREREQUISITE'
    return 'PREREQUISITE'


def _add_review_only_vpn_cli(plan, candidates):
    """Render disabled, non-secret review snippets; never feed the command export."""
    gateways = {item.target_name: item for item in plan.ike_gateways}
    ike = {item.target_name: item for item in plan.ike_crypto_profiles}
    esp = {item.target_name: item for item in plan.ipsec_crypto_profiles}
    tunnels = {item.target_name: item for item in plan.ipsec_tunnels}
    interfaces = {(item.source_vdom or "root", item.target_name): item for item in plan.interfaces}
    for candidate in candidates:
        gateway = gateways[candidate["gateway"]["target_name"]]
        tunnel = tunnels[candidate["tunnel"]["target_name"]]
        interface = interfaces[(tunnel.source_vdom or "root", tunnel.interface)]
        base = ("device", "network", "interface", "tunnel", "units", tunnel.interface)
        paths = [
            *cli_paths.ike_crypto_profile(ike[gateway.crypto_profile]),
            *cli_paths.ipsec_crypto_profile(esp[tunnel.crypto_profile]),
            base,
            *((*base, "ip", address) for address in interface.ipv4_addresses),
            *cli_paths.ike_gateway_candidate(gateway),
            *cli_paths.ipsec_tunnel_candidate(tunnel),
        ]
        candidate["review_only_cli"] = {
            "status": "NOT_DEPLOYABLE",
            "warning": ("Review only. Names, default values, authentication, VSYS/router ownership, "
                        "zone membership and forwarding must be verified. Do not apply or commit these commands."),
            "commands": [_serialize(path[1:]) for path in paths],
        }


def build_report(plan, commands, validation, item_commands=None, dispositions=None, render_blockers=None, decision_keys=None):
    from ..planning.vpn import vpn_candidate_details
    items = list(_items(plan))
    issue_counts = {}
    for issue in (validation.issues if validation else plan.issues):
        entry = issue_counts.setdefault(issue.code, {"code": issue.code, "message": issue.message, "count": 0})
        entry["count"] += 1
    counts = {status.value: sum(item.status is status for item in items) for status in PANMigrationStatus}
    dispositions = dispositions or {}
    render_blockers = render_blockers or {}
    decision_keys = decision_keys or {}
    def disposition(item):
        if validation is not None and _key(item) not in validation.renderable_item_keys:
            return PANRenderDisposition.BLOCK
        return dispositions.get(item_key(item), PANRenderDisposition.CREATE
            if item.status is PANMigrationStatus.SUPPORTED else PANRenderDisposition.BLOCK)
    disposition_counts = {status.value: sum(disposition(item) is status
                                             for item in items) for status in PANRenderDisposition}
    if not disposition_counts["CONFIGURE"]:
        disposition_counts.pop("CONFIGURE")
    command_renderable = sum(disposition(item) in {PANRenderDisposition.CREATE, PANRenderDisposition.CONFIGURE} and
                              (validation is None or _key(item) in validation.renderable_item_keys)
                              for item in items)
    satisfied = sum(disposition(item) is PANRenderDisposition.REUSE or
                    disposition(item) in {PANRenderDisposition.CREATE, PANRenderDisposition.CONFIGURE} and
                    (validation is None or _key(item) in validation.renderable_item_keys)
                    for item in items)
    exclusions = [_exclusion_category(item, disposition(item),
        render_blockers.get(item_key(item), ()), validation) for item in items]
    validation_codes = {}
    validation_messages = {}
    for issue in validation.issues if validation else ():
        ref = issue.source
        identity = (ref.source_vdom, ref.source_kind, ref.source_name, ref.source_policy_id)
        validation_codes.setdefault(identity, []).append(issue.code)
        validation_messages.setdefault(identity, []).append(issue.message)
    invalid_vpns = {(issue.source.source_vdom, issue.source.source_name)
                    for issue in validation.issues if issue.code == "invalid_vpn_candidate"} if validation else set()
    invalid_profile_sources = {(issue.source.source_vdom, issue.source.source_kind, issue.source.source_name)
                               for issue in validation.issues
                               if issue.code in {"invalid_vpn_profile_name", "invalid_vpn_crypto_profile",
                                                 "invalid_ike_crypto_profile", "invalid_ipsec_crypto_profile",
                                                 "legacy_vpn_crypto_export_held"}} if validation else set()
    invalid_profiles = {item.target_name for item in (*plan.ike_crypto_profiles, *plan.ipsec_crypto_profiles)
                        if (item.source_vdom, item.source_kind, item.source_name) in invalid_profile_sources}
    candidates = [candidate for candidate in vpn_candidate_details(plan, profile_allowed=lambda item:
                  disposition(item) in {PANRenderDisposition.CREATE, PANRenderDisposition.CONFIGURE,
                                        PANRenderDisposition.REUSE})
                  if (candidate["source_vdom"], candidate["source_name"]) not in invalid_vpns
                  and candidate["ike_crypto_profile"]["target_name"] not in invalid_profiles
                  and candidate["ipsec_crypto_profile"]["target_name"] not in invalid_profiles]
    expected = Counter((tunnel.source_vdom, tunnel.source_name) for tunnel in plan.ipsec_tunnels)
    actual = Counter((candidate["source_vdom"], candidate["source_name"]) for candidate in candidates)
    # Never report a partial split as a complete source VPN candidate.
    candidates = [candidate for candidate in candidates
                  if actual[(candidate["source_vdom"], candidate["source_name"])]
                  == expected[(candidate["source_vdom"], candidate["source_name"])]]
    _add_review_only_vpn_cli(plan, candidates)
    return {"vpn_candidates": candidates,
            "summary": {"counts": counts, "renderable": command_renderable,
                        "render_dispositions": disposition_counts, "satisfied": satisfied,
                        "command_renderable": command_renderable,
                        "commands": len(commands)},
            "cli_compatibility": {"reference_version": "11.1", "verification": "DOCUMENTED_SYNTAX",
                                  "device_validation": "UNVERIFIED", "other_versions": "UNVERIFIED"},
            "counts": counts,
            "commands": len(commands), "render_dispositions": disposition_counts,
            "satisfied": satisfied, "command_renderable": command_renderable,
            "export_counts": dict(Counter(exclusions)),
            "issue_summary": list(issue_counts.values()),
            "items": [{"item_key": item_key(item), "source_vdom": item.source_vdom, "source_kind": item.source_kind, "source_name": item.source_name,
                        "source_policy_id": item.source_policy_id, "source_object_type": item.source_object_type,
                        "target_vsys": item.target_vsys, "target_name": item.target_name,
                        **({'virtual_router': item.virtual_router} if item.source_object_type == 'static_route' else {}),
                        **({'source_contributors': [asdict(ref) for ref in item.source_contributors]} if item.source_object_type == 'zone' else {}),
                        "status": item.status.value, "warnings": list(item.warnings),
                        "blocking_reasons": list(dict.fromkeys([*(item.warnings if item.status is not PANMigrationStatus.SUPPORTED else ()), *render_blockers.get(item_key(item), ()), *validation_messages.get((item.source_vdom, item.source_kind, item.source_name, item.source_policy_id), ())])) if disposition(item) is PANRenderDisposition.BLOCK else [],
                        "decision_keys": list(decision_keys.get(item_key(item), ())),
                        "render_disposition": disposition(item).value,
                        "export_category": category,
                        "satisfied": (disposition(item) is PANRenderDisposition.REUSE or
                                      disposition(item) in {PANRenderDisposition.CREATE, PANRenderDisposition.CONFIGURE} and item.status is PANMigrationStatus.SUPPORTED
                                      and (validation is None or _key(item) in validation.renderable_item_keys)),
                        "command_renderable": (disposition(item) in {PANRenderDisposition.CREATE, PANRenderDisposition.CONFIGURE}
                                               and item.status is PANMigrationStatus.SUPPORTED
                                               and (validation is None or _key(item) in validation.renderable_item_keys)),
                        "renderable": (disposition(item) in {PANRenderDisposition.CREATE, PANRenderDisposition.CONFIGURE}
                                       and item.status is PANMigrationStatus.SUPPORTED
                                       and (validation is None or _key(item) in validation.renderable_item_keys)),
                        "render_blockers": [*item.warnings, *render_blockers.get(item_key(item), ()), *validation_codes.get((item.source_vdom, item.source_kind, item.source_name, item.source_policy_id), ())],
                        "rendered": bool((item_commands or {}).get(_key(item))),
                        "commands": list((item_commands or {}).get(_key(item), ())) } for item, category in zip(items, exclusions)]}


def _items(plan):
    for name in ("addresses", "address_groups", "services", "service_groups", "schedules", "interfaces", "zones", "static_routes", "dhcp_servers", "security_rules", "nat_rules", "management_profiles", "ike_crypto_profiles", "ipsec_crypto_profiles"):
        yield from getattr(plan, name)
