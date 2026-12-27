"""Deterministic Palo Alto set-command rendering."""

import json
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from . import cli_paths
from ..plan_dependencies import (target_identity, policy_fragment_groups, policy_order_predecessors,
                                central_nat_groups, build_plan_dependency_index,
                                expand_plan_dependents, route_fragment_groups)
from fwmigrate.conversion.fortigate_to_palo_alto.models import PANMigrationPlan, PANMigrationStatus
from fwmigrate.conversion.fortigate_to_palo_alto.target.plan_validation import PANRenderDisposition, item_key
from fwmigrate.conversion.fortigate_to_palo_alto.validation import MigrationValidationResult, validate_plan


@dataclass(frozen=True, slots=True)
class RenderedMigration:
    commands: tuple[str, ...]
    report: dict


def _v(value):
    text = "" if value is None else str(value)
    if any((ord(char) < 32 and char != "\n") or 127 <= ord(char) <= 159
           or char in "\u2028\u2029" for char in text):
        raise ValueError("CLI value contains an unsafe control character; correct the source value before rendering")
    if re.fullmatch(r"[A-Za-z0-9_./:@+-]+", text):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


class PANSetRenderer:
    def render(self, plan: PANMigrationPlan, validation: MigrationValidationResult | None = None, *,
               dispositions=None, render_blockers=None, decision_keys=None,
               configure_paths=None, virtual_router_names=()) -> RenderedMigration:
        rendered, _ = self._render_with_validation(
            plan, validation, dispositions=dispositions, render_blockers=render_blockers,
            decision_keys=decision_keys, configure_paths=configure_paths,
            virtual_router_names=virtual_router_names,
        )
        return rendered

    def _render_with_validation(self, plan, validation=None, *, dispositions=None,
                                render_blockers=None, decision_keys=None,
                                configure_paths=None, virtual_router_names=(), predecessors=None,
                                _prepared_validation=None):
        # Keep the renderer authoritative, including for direct callers.
        # The internal pipeline receives this same validation result for reporting.
        if predecessors is None:
            predecessors = policy_order_predecessors(plan)
        # Only the private, server-retained path can supply a prevalidated plan.
        # Public render() still recomputes validation and rejects mismatches.
        if _prepared_validation is not None and _prepared_validation.plan is not plan:
            raise ValueError("prepared validation belongs to a different plan")
        actual_validation = (_prepared_validation if _prepared_validation is not None
                             else validate_plan(plan, predecessors=predecessors))
        if validation is not None and validation != actual_validation:
            raise ValueError("validation result does not match this migration plan")
        validation = actual_validation
        allowed = validation.renderable_item_keys
        dispositions = dict(dispositions or {})
        render_blockers = {key: list(values) for key, values in (render_blockers or {}).items()}
        # Low-level callers can supply dispositions independently of the
        # approval pipeline. Never emit half of a partition in that case.
        groups = (*policy_fragment_groups(plan), *route_fragment_groups(plan))
        if central_nat_groups(plan):
            index = build_plan_dependency_index(plan, None, predecessors=predecessors)
            blocked = [key for key, value in dispositions.items() if value == PANRenderDisposition.BLOCK]
            for group in central_nat_groups(plan).values():
                blocked.extend(item_key(row) for row in group if _key(row) not in allowed or
                               dispositions.get(item_key(row)) in {PANRenderDisposition.REUSE, PANRenderDisposition.CONFIGURE})
            for key in expand_plan_dependents(index, blocked):
                dispositions[key] = PANRenderDisposition.BLOCK
                render_blockers.setdefault(key, []).append('CENTRAL_NAT_DEPENDENCY_BLOCKED')
        if groups:
            changed = True
            while changed:
                changed = False
                for group in groups:
                    if any(dispositions.get(item_key(row)) == PANRenderDisposition.BLOCK or _key(row) not in allowed for row in group):
                        for row in group:
                            key = item_key(row)
                            if dispositions.get(key) != PANRenderDisposition.BLOCK:
                                dispositions[key] = PANRenderDisposition.BLOCK
                                render_blockers.setdefault(key, []).append("ROUTE_FRAGMENT_GROUP_BLOCKED" if row.source_object_type == "static_route" else "POLICY_FRAGMENT_GROUP_BLOCKED")
                                changed = True
                # A later overlapping rule must not survive a removed predecessor.
                for row in plan.security_rules:
                    key = item_key(row)
                    if dispositions.get(key) != PANRenderDisposition.BLOCK and any(
                            dispositions.get(item_key(parent)) == PANRenderDisposition.BLOCK
                            for parent in predecessors.get(key, ())):
                        dispositions[key] = PANRenderDisposition.BLOCK
                        render_blockers.setdefault(key, []).append("POLICY_PREDECESSOR_BLOCKED")
                        changed = True
        decision_keys = decision_keys or {}
        disposition = lambda item: dispositions.get(item_key(item), PANRenderDisposition.CREATE
            if item.status is PANMigrationStatus.SUPPORTED else PANRenderDisposition.BLOCK)
        can_create = lambda item: disposition(item) in {PANRenderDisposition.CREATE, PANRenderDisposition.CONFIGURE}
        def paths_for(item, factory):
            if disposition(item) is PANRenderDisposition.CONFIGURE:
                paths = (configure_paths or {}).get(item_key(item), ())
                if not paths:
                    raise ValueError("CONFIGURE requires validated additive command paths")
                return paths
            return factory(item)
        commands = []
        management_profiles = [(item, cli_paths.management_profile(item)) for item in plan.management_profiles
            if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)]
        vpn_profiles = [
            (item, paths_for(item, factory))
            for family, factory in (("ike_crypto_profiles", cli_paths.ike_crypto_profile),
                                    ("ipsec_crypto_profiles", cli_paths.ipsec_crypto_profile))
            for item in getattr(plan, family)
            if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)
        ]
        interface_items = [
            (item, paths_for(item, cli_paths.interface))
            for item in plan.interfaces
            if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)
        ]
        interface_items.sort(key=lambda entry: bool(entry[0].parent))
        interface_pre = [
            (item, [path for path in paths if path[0] == "device_pre"])
            for item, paths in interface_items
        ]
        interface_pre = [(item, paths) for item, paths in interface_pre if paths]
        interface_imports = [
            (item, [path for path in paths if path[0] == "vsys"])
            for item, paths in interface_items
        ]
        interface_imports = [(item, paths) for item, paths in interface_imports if paths]
        interface_post = [
            (item, [path for path in paths if path[0] == "device_post"])
            for item, paths in interface_items
        ]
        interface_post = [(item, paths) for item, paths in interface_post if paths]

        scopes = (("addresses", cli_paths.address), ("address_groups", cli_paths.address_group),
                  ("services", cli_paths.service), ("service_groups", cli_paths.service_group),
                  ("schedules", cli_paths.schedule), ("zones", cli_paths.zone),
                  ("nat_rules", cli_paths.nat_rule), ("security_rules", cli_paths.security_rule))
        vsys_items = [*interface_imports, *[
            (item, paths_for(item, path)) for name, path in scopes for item in getattr(plan, name)
            if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)
        ]]
        vsys_commands = []
        item_commands = {
            _key(item): [_serialize(("vsys", item.target_vsys, *path[1:]))
                         if path[0] == "vsys" else _serialize(path[1:]) for path in paths]
            for item, paths in interface_items
        }
        for vsys in dict.fromkeys(item.target_vsys for item, _ in vsys_items if item.target_vsys is not None):
            scoped_items = [(item, paths) for item, paths in vsys_items if item.target_vsys == vsys]
            vsys_commands.extend(self._render_vsys_scope(vsys, scoped_items))
            for item, paths in scoped_items:
                item_commands.setdefault(_key(item), []).extend(
                    command for command in (_serialize(("vsys", vsys, *path[1:])) for path in paths)
                    if command not in item_commands.setdefault(_key(item), [])
                )
        routes = [(item, cli_paths.static_route(item)) for item in plan.static_routes
                  if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)]
        item_commands.update({_key(item): [_serialize(path[1:]) for path in paths] for item, paths in management_profiles})
        item_commands.update({_key(item): [_serialize(path[1:]) for path in paths] for item, paths in vpn_profiles})
        dhcp_servers = [(item, cli_paths.dhcp_server(item)) for item in plan.dhcp_servers
                        if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)]
        item_commands.update({_key(item): [_serialize(path[1:]) for path in paths] for item, paths in routes})
        item_commands.update({_key(item): [_serialize(path[1:]) for path in paths] for item, paths in dhcp_servers})
        commands.extend(self._render_device_scope(management_profiles))
        commands.extend(self._render_device_scope(vpn_profiles))
        commands.extend(self._render_device_scope(interface_pre))
        commands[0:0] = [_serialize(("network", "virtual-router", name)) for name in dict.fromkeys(virtual_router_names)]
        commands.extend(vsys_commands)
        device_tail = [*interface_post, *dhcp_servers, *routes]
        commands.extend(self._render_device_scope(device_tail))
        return RenderedMigration(tuple(commands), _report(plan, commands, validation, item_commands,
                                                          dispositions, render_blockers, decision_keys)), validation

    def _render_vsys_scope(self, vsys, items):
        return [_serialize(("vsys", vsys, *path[1:])) for _, paths in items for path in paths]

    def _render_device_scope(self, items):
        if not items:
            return []
        commands = []
        commands.extend(_serialize(path[1:]) for _, paths in items for path in paths)
        return commands

    def write_files(self, rendered: RenderedMigration, output: str | Path) -> None:
        output = Path(output)
        output.mkdir(parents=True, exist_ok=True)
        (output / "palo_alto_config.set").write_text("\n".join(rendered.commands), encoding="utf-8")
        (output / "migration_report.json").write_text(json.dumps(rendered.report, indent=2), encoding="utf-8")

def _serialize(path):
    return "set " + " ".join(value if value in {"[", "]"} else _v(value) for value in path)


def _key(item):
    return target_identity(item)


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


def _report(plan, commands, validation, item_commands=None, dispositions=None, render_blockers=None, decision_keys=None):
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
