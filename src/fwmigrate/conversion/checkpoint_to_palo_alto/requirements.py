"""Decision requirements for Check Point R81 to Palo Alto PAN-OS 11.1."""

from .models import CPPANMigrationDecision
from .planning.source_scope import available_domains, source_scopes
from ..checkpoint_ordered_layers import ALL_PACKAGE_LAYERS


def build_mapping_requirements(config, options):
    domains = available_domains(config)
    scopes = domains if domains else source_scopes(config)
    packages = sorted({p.name for p in getattr(config, "policy_packages", ()) or () if getattr(p, "name", None)})
    layers = sorted({ly.name for ly in getattr(config, "access_layers", ()) or () if getattr(ly, "name", None) and not getattr(ly, "parent_rule_uid", None)})
    return (
        CPPANMigrationDecision(
            key="source_domain",
            source_scope=options.source_domain,
            source_kind="source_domain",
            source_name=options.source_domain or "",
            target_field="source_domain",
            label="Source Check Point Domain",
            value=options.source_domain if domains else (options.source_domain or "default"),
            choices=scopes,
        ),
        CPPANMigrationDecision(
            key="policy_package",
            source_scope=options.source_domain,
            source_kind="policy_package",
            source_name=options.policy_package or "",
            target_field="policy_package",
            label="Check Point Policy Package",
            value=options.policy_package or (packages[0] if len(packages) == 1 else ""),
            choices=tuple(packages),
        ),
        CPPANMigrationDecision(
            key="access_layer",
            source_scope=options.source_domain,
            source_kind="access_layer",
            source_name=options.access_layer or "",
            target_field="access_layer",
            label="Check Point Access Layer / Package Scope",
            value=options.access_layer or (layers[0] if len(layers) == 1 else ALL_PACKAGE_LAYERS if layers else ""),
            choices=tuple(layers) + ((ALL_PACKAGE_LAYERS,) if len(layers) > 1 else ()),
        ),
        CPPANMigrationDecision(
            key="target_vsys",
            source_scope=options.source_domain,
            source_kind="target_vsys",
            source_name=options.target_vsys,
            target_field="target_vsys",
            label="Target PAN-OS VSYS",
            value=options.target_vsys,
        ),
        CPPANMigrationDecision(
            key="virtual_router",
            source_scope=options.source_domain,
            source_kind="virtual_router",
            source_name=options.virtual_router,
            target_field="virtual_router",
            label="Target PAN-OS Virtual Router",
            value=options.virtual_router,
        ),
    )
