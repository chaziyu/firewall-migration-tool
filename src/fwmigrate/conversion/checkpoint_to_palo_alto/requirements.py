"""Decision requirements for Check Point R81 to Palo Alto PAN-OS 11.1."""

from .models import CPPANMigrationDecision
from ..checkpoint_source_scope import _domain_aliases, available_domains, gateway_choices, in_source_domain
from ..checkpoint_ordered_layers import ALL_PACKAGE_LAYERS
from .planning.objects import ref_uid_name


def build_mapping_requirements(config, options, *, planning_scope="full", domains=None, aliases=None):
    domains = available_domains(config) if domains is None else domains
    scopes = domains or ("default",)
    if planning_scope not in {"full", "addresses", "services", "objects"}:
        raise ValueError("Unsupported Check Point planning scope")
    aliases = _domain_aliases(config) if aliases is None else aliases
    packages = sorted({p.name for p in (getattr(config, "policy_packages", ()) or ()) if getattr(p, "name", None) and in_source_domain(p, options.source_domain, aliases)}) if planning_scope == "full" else []
    layers = sorted({ly.name for ly in (getattr(config, "access_layers", ()) or ()) if getattr(ly, "name", None) and not getattr(ly, "parent_rule_uid", None) and in_source_domain(ly, options.source_domain, aliases)}) if planning_scope == "full" else []
    decisions = (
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
    if planning_scope == "full":
        gateway_names = gateway_choices(config, options.source_domain, aliases)
        gaia_names = sorted({(getattr(iface, "gateway", None) or getattr(iface, "gateway_uid", None)
                                or getattr(iface, "cluster_member", None))
            for iface in (*getattr(config, "gaia_interfaces", ()), *getattr(config, "gaia_static_routes", ()))
            if (getattr(iface, "gateway", None) or getattr(iface, "gateway_uid", None) or getattr(iface, "cluster_member", None))
            and in_source_domain(iface, options.source_domain, aliases)})
        for key, label, names in (("source_gateway", "Source gateway", gateway_names),
                                  ("gaia_gateway", "Source Gaia device", gaia_names)):
            value = getattr(options, key)
            if len(names) > 1 or value:
                decisions += (CPPANMigrationDecision(key=key, source_scope=options.source_domain, source_kind=key,
                    source_name=value or "", target_field=key, label=label, value=value or "", choices=tuple(names)),)
    return tuple(row for row in decisions if planning_scope == "full" or row.key not in {"policy_package", "access_layer"})


def topology_mapping_requirements(scoped, options, topology):
    """Expose editable target names for the selected Gaia gateway only."""
    rows = []
    for iface in scoped.gaia_interfaces:
        name = getattr(iface, "name", None)
        if not name or (getattr(iface, "state", None) or "on").lower() in {"off", "down", "disabled"}:
            continue
        interface = topology.interfaces_by_name.get(name)
        _, source_zone = ref_uid_name(getattr(iface, "zone", None))
        interface_value = interface.target_name if interface and "MISSING_INTERFACE_MAPPING" not in interface.blockers else None
        zone_value = options.zone_mapping.get(name) or options.zone_mapping.get(source_zone) or source_zone
        for family, value, label in (("interfaces", interface_value, "Target interface"),
                                     ("zones", zone_value, "Target zone")):
            rows.append(CPPANMigrationDecision(key=f"{family}:{name}", source_scope=scoped.scope_label,
                source_kind=family, source_name=name, target_field=family,
                label=f"{label} for {name}", value=value))
    return tuple(rows)
