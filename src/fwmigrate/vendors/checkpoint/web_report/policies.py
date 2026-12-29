from __future__ import annotations

from typing import Any

from fwmigrate.source_reporting.cell_values import match_conditions_text

from ..object_evidence import object_id
from .shared import _project, _project_dict, build_domain_names, display_scope


def build_policy_rows(*, config, derived, ref_names) -> list[dict[str, Any]]:
    domain_names = build_domain_names(config)
    positions = {
        id(rule): position for position, rule in enumerate(config.access_rules)
    }
    occurrences = {}
    for entry in derived.policy_traversal.entries:
        key = id(entry.source_rule)
        occurrences[key] = occurrences.get(key, 0) + 1
    rows: list[dict[str, Any]] = []
    for entry in derived.policy_traversal.entries:
        rule = entry.source_rule
        backup_ordering = rule.raw_extra.get("backup-ordering")
        action_list = ref_names((rule.action,)) if rule.action is not None else ()
        inline_list = (
            ref_names((rule.inline_layer,)) if rule.inline_layer is not None else ()
        )
        conditions = []
        for label, refs in (("VPN", rule.vpn), ("Time", rule.time), ("Install on", rule.install_on), ("Content", rule.content)):
            names = ref_names(refs)
            if names and (label == "Install on" or any(str(name).lower() not in {"any", "all", "always", "none"} for name in names)):
                conditions.append((label, names))
        for label, enabled in (
            ("Source negated", rule.source_negate), ("Destination negated", rule.destination_negate),
            ("Service negated", rule.service_negate), ("Content negated", rule.content_negate),
            ("Application negated", rule.raw_extra.get("backup-application-negate") if backup_ordering else None),
        ):
            if enabled is True or str(enabled).lower() in {"true", "yes", "1"}:
                conditions.append((None, label))
        rows.append(
            _project_dict(
                {
                    "match_conditions": match_conditions_text(conditions),
                    "policy_id": rule.rule_number
                    if backup_ordering
                    else entry.rule_order,
                    "object_id": (
                        object_id("access_rules", rule, positions[id(rule)])
                        if occurrences[id(rule)] == 1 and id(rule) in positions
                        else None
                    ),
                    "name": entry.rule_name,
                    "source_addresses": ref_names(rule.source),
                    "destination_addresses": ref_names(rule.destination),
                    "services": ref_names(
                        (*(rule.service or ()), *(rule.services_and_applications or ()))
                    ),
                    "service_objects": ref_names(rule.service),
                    "services_and_applications": ref_names(
                        rule.services_and_applications
                    ),
                    "action": action_list[0] if action_list else None,
                    "source_order": None if backup_ordering else entry.rule_order,
                    "backup_ordering": backup_ordering,
                    "backup_candidate_order": rule.raw_extra.get("backup-candidate-order"),
                    "backup_track_settings": rule.raw_extra.get("backup-track-settings"),
                    "backup_captive_portal_enabled": rule.backup_captive_portal_enabled,
                    "backup_rule_source_fields": rule.raw_extra.get("backup-source-fields"),
                    "backup_inline_placement_evidence": rule.raw_extra.get("backup-inline-placement-evidence"),
                    "backup_position": rule.raw_extra.get("backup-position")
                    if backup_ordering
                    else None,
                    "backup_placement_enabled": rule.raw_extra.get(
                        "backup-placement-enabled"
                    )
                    if backup_ordering
                    else None,
                    "backup_effectively_enabled": rule.raw_extra.get(
                        "backup-effectively-enabled"
                    )
                    if backup_ordering
                    else None,
                    "package": entry.package_name,
                    "layer": entry.layer_name,
                    "section": entry.section_name,
                    "inline_layer": inline_list[0] if inline_list else None,
                    "inline_depth": entry.inline_depth,
                    "traversal_position": entry.traversal_position,
                    "domain": display_scope(entry.domain, None, domain_names),
                    "scope": display_scope(entry.domain, None, domain_names),
                    "rule_uid": entry.rule_uid,
                    "package_uid": entry.package_uid,
                    "layer_uid": entry.layer_uid,
                    "parent_rule_uid": entry.parent_rule_uid,
                    "section_path": list(entry.section_path),
                    "enabled": rule.enabled,
                    "vpn": ref_names(rule.vpn),
                    "track": next(iter(ref_names((rule.track,))), None),
                    "time": ref_names(rule.time),
                    "install_on": ref_names(rule.install_on),
                    "content": ref_names(rule.content),
                    "source_negate": rule.source_negate,
                    "destination_negate": rule.destination_negate,
                    "service_negate": rule.service_negate,
                    "backup_application_negate": rule.raw_extra.get(
                        "backup-application-negate"
                    )
                    if backup_ordering
                    else None,
                    "content_negate": rule.content_negate,
                    "comments": rule.comments,
                    "source_plane": rule.source_plane,
                    "review": [_project(i) for i in entry.issues],
                }
            )
        )
    return rows
