"""Default scope/package/layer proposals for Check Point to FortiGate."""

from dataclasses import replace

from ..planning.source_scope import available_domains
from ...checkpoint_ordered_layers import ALL_PACKAGE_LAYERS


def propose_target_options(config, options):
    domains = available_domains(config)
    selected_domain = options.source_domain
    if not selected_domain and len(domains) == 1:
        selected_domain = domains[0]
    elif not selected_domain and not domains:
        selected_domain = "default"

    packages = sorted({p.name for p in getattr(config, "policy_packages", ()) or () if getattr(p, "name", None)})
    layers = sorted({ly.name for ly in getattr(config, "access_layers", ()) or () if getattr(ly, "name", None) and not getattr(ly, "parent_rule_uid", None)})

    return replace(
        options,
        source_domain=selected_domain,
        policy_package=options.policy_package or (packages[0] if len(packages) == 1 else None),
        access_layer=options.access_layer or (layers[0] if len(layers) == 1 else ALL_PACKAGE_LAYERS if layers else None),
    )
