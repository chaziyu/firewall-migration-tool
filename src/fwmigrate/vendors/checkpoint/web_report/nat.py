from __future__ import annotations

from .shared import _project, build_domain_names, display_scope, ref_names


def build_nat_rows(*, config, derived):
    domain_names = build_domain_names(config)
    backup_rules = {
        (rule.uid, rule.domain_uid or rule.domain): rule
        for rule in config.nat_rules
        if rule.raw_extra.get("backup-ordering")
    }

    def backup_order(v):
        rule = backup_rules.get((v.source_uid, v.domain))
        return (
            {
                "rule_order": rule.rule_number,
                "effective_precedence": None,
                "backup_ordering": rule.raw_extra["backup-ordering"],
                "backup_candidate_order": rule.raw_extra.get("backup-candidate-order"),
                "backup_position": rule.raw_extra.get("backup-position"),
                "backup_placement_enabled": rule.raw_extra.get(
                    "backup-placement-enabled"
                ),
                "backup_effectively_enabled": rule.raw_extra.get(
                    "backup-effectively-enabled"
                ),
            }
            if rule
            else {
                "rule_order": v.rule_order,
                "effective_precedence": v.effective_precedence,
            }
        )

    nat = [
        {
            "source_kind": v.source_kind,
            "source_owner": v.owner_name or v.source_name,
            "translation_classification": v.translation_method,
            "original_source": ref_names(v.original_source),
            "original_destination": ref_names(v.original_destination),
            "translated_source": ref_names(v.translated_source),
            "translated_destination": ref_names(v.translated_destination),
            "original_service": ref_names(v.original_service),
            "translated_service": ref_names(v.translated_service)
            if v.translated_service is not None
            else None,
            **backup_order(v),
            "enabled": v.enabled,
            "domain": display_scope(v.domain, None, domain_names),
            "scope": display_scope(v.domain, None, domain_names),
            "package": v.package_name,
            "package_uid": v.package_uid,
            "source_uid": v.source_uid,
            "owner_uid": v.owner_uid,
            "install_on": ref_names(v.install_on),
            "auto_generated": v.auto_generated,
            "reconciled_owner_uid": v.reconciled_owner_uid,
            "reconciled_rule_uids": list(v.reconciled_rule_uids),
            "issues": [_project(i) for i in v.issues],
        }
        for v in derived.nat.views
    ]
    return nat
