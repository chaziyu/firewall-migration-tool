"""Native source scope and explicit Check Point placement choices."""

from .models import CPMigrationDecision
from .planning.source_scope import source_scopes
from fwmigrate.vendors.palo_alto.source_model import pan_scope_identity


def build_mapping_requirements(source, options):
    fields = [
        ("source_scope", "PAN-OS device / VSYS", options.source_scope, source_scopes(source)),
        ("management_api_version", "Management API version", options.management_api_version, ("1.8.1",)),
    ]
    if options.target_mode == "new":
        fields.append(("policy_package", "New policy package", options.policy_package, ()))
    active = [row for row in getattr(source, "nat_rules", ()) if row.disabled != "yes" and row.scope and
              (row.scope.kind == "shared" or pan_scope_identity(row.scope) == options.source_scope)]
    hide_candidate = (len(active) == 1 and active[0].from_zones == ["any"] and active[0].to_zones == ["any"]
                      and getattr(active[0].source_translation, "translation_type", None) == "dynamic-ip-and-port"
                      and len(getattr(active[0].source_translation, "translated_addresses", ()) or ()) == 1)
    if options.target_mode == "new" and hide_candidate:
        fields.extend((("management_target", "Management server", options.management_target, ()),
                       ("management_domain", "Management Domain", options.management_domain, ()),
                       ("install_on", "Single NAT installation gateway", options.install_on[0] if len(options.install_on) == 1 else None, ())))
    if options.target_mode == "existing":
        fields.extend((key, label, getattr(options, key), ()) for key, label in (
            ("management_target", "Management server"), ("management_domain", "Management Domain")))
    return tuple(CPMigrationDecision(f"checkpoint:{key}", options.source_scope, "target", "Check Point",
                                    key, label, value, choices) for key, label, value, choices in fields if not value)


__all__ = ["source_scopes", "build_mapping_requirements"]
