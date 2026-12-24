"""Decision requirements for Check Point R81 to FortiOS 7.4.6."""

from .models import CPFGMigrationDecision
from .planning.source_scope import available_domains, source_scopes
from ..checkpoint_ordered_layers import ALL_PACKAGE_LAYERS


def build_mapping_requirements(config, options):
    domains = available_domains(config)
    scopes = domains if domains else source_scopes(config)
    packages = sorted({p.name for p in getattr(config, "policy_packages", ()) or () if getattr(p, "name", None)})
    layers = sorted({ly.name for ly in getattr(config, "access_layers", ()) or () if getattr(ly, "name", None) and not getattr(ly, "parent_rule_uid", None)})
    return (
        CPFGMigrationDecision(
            key="source_domain",
            source_scope=options.source_domain,
            source_kind="source_domain",
            source_name=options.source_domain or "",
            target_field="source_domain",
            label="Source Check Point Domain",
            value=options.source_domain if domains else (options.source_domain or "default"),
            choices=scopes,
        ),
        CPFGMigrationDecision(
            key="policy_package",
            source_scope=options.source_domain,
            source_kind="policy_package",
            source_name=options.policy_package or "",
            target_field="policy_package",
            label="Check Point Policy Package",
            value=options.policy_package or (packages[0] if len(packages) == 1 else ""),
            choices=tuple(packages),
        ),
        CPFGMigrationDecision(
            key="access_layer",
            source_scope=options.source_domain,
            source_kind="access_layer",
            source_name=options.access_layer or "",
            target_field="access_layer",
            label="Check Point Access Layer / Package Scope",
            value=options.access_layer or (layers[0] if len(layers) == 1 else ALL_PACKAGE_LAYERS if layers else ""),
            choices=tuple(layers) + ((ALL_PACKAGE_LAYERS,) if len(layers) > 1 else ()),
        ),
        CPFGMigrationDecision(
            key="target_vdom",
            source_scope=options.source_domain,
            source_kind="target_vdom",
            source_name=options.target_vdom,
            target_field="target_vdom",
            label="Target FortiGate VDOM",
            value=options.target_vdom,
        ),
    )
