"""Read-only domain, policy-package, and access-layer scoping for Check Point."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fwmigrate.vendors.checkpoint.transform import build_scoped_view
from .checkpoint_source_evidence import evaluate_traffic_scope, unimplemented_families
from .checkpoint_ordered_layers import ALL_PACKAGE_LAYERS


def _obj_domain(obj: Any) -> str | None:
    return getattr(obj, "domain", None) or getattr(obj, "domain_uid", None)


_DOMAIN_FAMILIES = (
    "hosts", "networks", "address_ranges", "dns_domains", "wildcard_addresses", "dynamic_addresses",
    "updatable_objects", "groups", "groups_with_exclusion", "services", "service_groups",
    "times", "time_groups", "security_zones", "gateways", "clusters", "gaia_interfaces",
    "gaia_static_routes", "policy_packages", "access_layers", "access_rules", "nat_rules",
)


def _domain_aliases(config):
    aliases, names = {}, {}

    def register(name, uid):
        if name and uid:
            if name in names and names[name] != uid:
                raise ValueError("Ambiguous Check Point domain name")
            names[name] = uid
        identity = name or uid
        if not identity:
            return
        for alias in (name, uid):
            if alias:
                if alias in aliases and aliases[alias] != identity:
                    raise ValueError("Ambiguous Check Point domain identity")
                aliases[alias] = identity

    for domain in getattr(config, "domains", ()) or ():
        register(getattr(domain, "name", None), getattr(domain, "uid", None))
    # Exports can omit show-domains while carrying explicit name/UID pairs.
    for family in _DOMAIN_FAMILIES:
        for item in getattr(config, family, ()) or ():
            name, uid = getattr(item, "domain", None), getattr(item, "domain_uid", None)
            if name and uid:
                register(name, uid)
    return aliases


def in_source_domain(item, domain, aliases):
    if not domain:
        return True
    name, uid = getattr(item, "domain", None), getattr(item, "domain_uid", None)
    if name and uid and aliases.get(uid, uid) != aliases.get(name, name):
        raise ValueError("Conflicting Check Point domain identity")
    identity = name or uid
    return identity is None or aliases.get(identity, identity) == aliases.get(domain, domain)


def available_domains(config: Any, *, aliases=None) -> tuple[str, ...]:
    aliases = _domain_aliases(config) if aliases is None else aliases
    names: set[str] = set()
    for d in getattr(config, "domains", ()) or ():
        if getattr(d, "name", None):
            names.add(str(d.name))
        elif getattr(d, "uid", None):
            names.add(str(d.uid))
    for bucket in _DOMAIN_FAMILIES:
        for item in getattr(config, bucket, ()) or ():
            dom = _obj_domain(item)
            if dom:
                names.add(str(aliases.get(dom, dom)))
    return tuple(sorted(names))


def source_scopes(config: Any) -> tuple[str, ...]:
    domains = available_domains(config)
    return domains if domains else ("default",)


@dataclass(frozen=True, slots=True)
class ScopedCheckPointConfig:
    """Read-only domain/package/layer-filtered projection of CheckPointConfig."""

    scope_label: str
    selected_domain: str | None
    selected_package: str | None
    selected_layer: str | None
    hosts: tuple[Any, ...]
    networks: tuple[Any, ...]
    address_ranges: tuple[Any, ...]
    dns_domains: tuple[Any, ...]
    wildcard_addresses: tuple[Any, ...]
    dynamic_addresses: tuple[Any, ...]
    updatable_objects: tuple[Any, ...]
    groups: tuple[Any, ...]
    groups_with_exclusion: tuple[Any, ...]
    services: tuple[Any, ...]
    service_groups: tuple[Any, ...]
    times: tuple[Any, ...]
    time_groups: tuple[Any, ...]
    security_zones: tuple[Any, ...]
    access_layers: tuple[Any, ...]
    access_rules: tuple[Any, ...]
    nat_rules: tuple[Any, ...]
    gaia_interfaces: tuple[Any, ...]
    gaia_static_routes: tuple[Any, ...]
    selected_gateway: str | None = None
    traffic_blockers: tuple[str, ...] = ()
    excluded_rules: int = 0
    inline_links: tuple[tuple[str, str], ...] = ()
    unsupported_families: tuple[tuple[str, int], ...] = ()


def resolve_source_scope(
    config: Any,
    options,
    derived: Any = None,
    *, finding_type, planning_scope="full", domains=None, aliases=None,
):
    if planning_scope not in {"full", "addresses", "services", "objects"}:
        raise ValueError("Unsupported Check Point planning scope")
    domains = available_domains(config) if domains is None else domains
    selected_domain = options.source_domain
    if len(domains) > 1:
        if not selected_domain:
            return None, finding_type(
                code="SOURCE_DOMAIN_REQUIRED",
                severity="error",
                message=f"Multi-domain Check Point export requires explicit source_domain (available: {', '.join(domains)}).",
                source_path="domains",
                blocking=True,
            )
        if selected_domain not in domains:
            return None, finding_type(
                code="SOURCE_DOMAIN_UNKNOWN",
                severity="error",
                message=f"Requested source_domain '{selected_domain}' not found in {list(domains)}.",
                source_path="domains",
                blocking=True,
            )
    elif len(domains) == 1:
        if selected_domain and selected_domain not in {domains[0], "default"}:
            return None, finding_type(
                code="SOURCE_DOMAIN_UNKNOWN",
                severity="error",
                message=f"Requested source_domain '{selected_domain}' does not match '{domains[0]}'.",
                source_path="domains",
                blocking=True,
            )
        selected_domain = domains[0]
    else:
        if selected_domain not in {None, "default"}:
            return None, finding_type("SOURCE_DOMAIN_UNKNOWN", "error",
                f"Requested source_domain '{selected_domain}' is not present in the source.", source_path="domains", blocking=True)
        selected_domain = None

    aliases = _domain_aliases(config) if aliases is None else aliases

    def _in_domain(item: Any) -> bool:
        if selected_domain is None:
            return True
        return in_source_domain(item, selected_domain, aliases)

    def _keep(items):
        return tuple(item for item in (items or ()) if _in_domain(item))

    if planning_scope != "full":
        address_fields = ("hosts", "networks", "address_ranges", "dns_domains", "wildcard_addresses",
                          "dynamic_addresses", "updatable_objects", "groups", "groups_with_exclusion")
        service_fields = ("services", "service_groups")
        # Check identities across object families before constructing either target's indexes.
        seen_uids = set()
        for family in (*address_fields, *service_fields):
            unnamed = set()
            for obj in _keep(getattr(config, family, ())):
                uid, name = getattr(obj, "uid", None), getattr(obj, "name", None)
                if (uid and uid in seen_uids) or (not uid and name in unnamed):
                    return None, finding_type("SOURCE_OBJECT_IDENTITY_AMBIGUOUS", "error",
                        "Duplicate source identity requires unambiguous collection evidence.",
                        source_path=family, blocking=True)
                if uid:
                    seen_uids.add(uid)
                else:
                    unnamed.add(name)
        selected_fields = set(address_fields if planning_scope != "services" else ())
        selected_fields.update(service_fields if planning_scope != "addresses" else ())
        fields = (*address_fields, *service_fields, "times", "time_groups", "security_zones",
                  "access_layers", "access_rules", "nat_rules", "gaia_interfaces", "gaia_static_routes")
        return ScopedCheckPointConfig(
            scope_label=selected_domain or "default", selected_domain=selected_domain,
            selected_package=None, selected_layer=None,
            **{field: _keep(getattr(config, field, ())) if field in selected_fields else () for field in fields},
        ), None

    packages = [p for p in getattr(config, "policy_packages", ()) or () if _in_domain(p)]
    pkg_names = sorted({p.name for p in packages if getattr(p, "name", None)})
    selected_pkg = options.policy_package
    if not selected_pkg and len(pkg_names) == 1:
        selected_pkg = pkg_names[0]
    elif not selected_pkg and len(pkg_names) > 1:
        return None, finding_type(
            code="POLICY_PACKAGE_REQUIRED",
            severity="error",
            message=f"Multiple Check Point policy packages present ({', '.join(pkg_names)}); specify policy_package.",
            source_path="policy_packages",
            blocking=True,
        )
    elif selected_pkg and pkg_names and selected_pkg not in pkg_names:
        return None, finding_type(
            code="POLICY_PACKAGE_UNKNOWN",
            severity="error",
            message=f"Requested policy_package '{selected_pkg}' not found in {pkg_names}.",
            source_path="policy_packages",
            blocking=True,
        )

    layers = [ly for ly in getattr(config, "access_layers", ()) or () if _in_domain(ly) and not getattr(ly, "parent_rule_uid", None)]
    layer_names = sorted({ly.name for ly in layers if getattr(ly, "name", None)})
    selected_layer = None if options.access_layer == ALL_PACKAGE_LAYERS else options.access_layer
    if not selected_layer and len(layer_names) == 1:
        selected_layer = layer_names[0]
    elif selected_layer and layer_names and selected_layer not in layer_names:
        return None, finding_type(
            code="ACCESS_LAYER_UNKNOWN",
            severity="error",
            message=f"Requested access_layer '{selected_layer}' not found in {layer_names}.",
            source_path="access_layers",
            blocking=True,
        )

    scope_view = None
    if derived is not None:
        scope_view = build_scoped_view(
            config, derived,
            domain=None if selected_domain == "default" else selected_domain,
            package=selected_pkg,
            gateway=options.source_gateway,
            gaia_gateway=options.gaia_gateway,
            collection=getattr(derived, "collection_incomplete", ()),
        )
        gateway_issues = [issue for issue in scope_view.issues if "gateway" in issue.casefold() and
                          ("multiple" in issue.casefold() or (options.source_gateway and "selected" in issue.casefold()))]
        if gateway_issues:
            return None, finding_type(
                code="SOURCE_GATEWAY_REQUIRED" if not options.source_gateway else "SOURCE_GATEWAY_UNKNOWN",
                severity="error", message=" ".join(gateway_issues), source_path="gateways", blocking=True,
            )
        if selected_layer and scope_view.package and scope_view.ordered_layers and not any(
            selected_layer in {layer.uid, layer.name} for layer in scope_view.ordered_layers
        ):
            return None, finding_type(
                code="ACCESS_LAYER_PACKAGE_MISMATCH", severity="error",
                message=f"Requested access_layer '{selected_layer}' is not part of policy_package '{selected_pkg}'.",
                source_path="access_layers", blocking=True,
            )

    def _keep(items: Any) -> tuple[Any, ...]:
        return tuple(item for item in (items or ()) if _in_domain(item))

    # Duplicate UID or duplicate unnamed identities cannot be allocated safely.
    # Reject the scope explicitly rather than crashing on duplicate plan keys.
    collections = ("hosts", "networks", "address_ranges", "dns_domains", "wildcard_addresses",
                   "dynamic_addresses", "updatable_objects", "groups", "groups_with_exclusion",
                   "services", "service_groups", "access_rules", "nat_rules")
    seen_uids = set()
    for family in collections:
        unnamed = set()
        for obj in _keep(getattr(config, family, ())):
            uid = getattr(obj, "uid", None)
            name = getattr(obj, "name", None)
            if uid and uid in seen_uids or not uid and name in unnamed:
                return None, finding_type("SOURCE_OBJECT_IDENTITY_AMBIGUOUS", "error",
                    "Duplicate source identity requires unambiguous collection evidence.",
                    source_path=family, blocking=True)
            if uid:
                seen_uids.add(uid)
            else:
                unnamed.add(name)

    allow_unscoped_package = selected_pkg is None or len(pkg_names) == 1
    allow_unscoped_layer = selected_layer is None or len(layer_names) == 1
    # Include collected descendants of the selected package root. The evidence
    # gate independently verifies exact parent ownership and complete traversal.
    inline_descendants = set()
    if scope_view and len(scope_view.ordered_layers) == 1 and (not selected_layer or selected_layer in {scope_view.ordered_layers[0].uid, scope_view.ordered_layers[0].name}):
        inline_descendants = {id(entry.source_rule) for entry in (*scope_view.applicable_traversal_entries, *scope_view.excluded_traversal_entries, *(entry for entry, _ in scope_view.unresolved_install_on_entries)) if entry.inline_depth > 0}
    access_rules = tuple(
        r
        for r in _keep(getattr(config, "access_rules", ()))
        if (selected_pkg is None or getattr(r, "package", None) == selected_pkg or (getattr(r, "package", None) is None and allow_unscoped_package))
        and (id(r) in inline_descendants or selected_layer is None or getattr(r, "layer", None) == selected_layer or (getattr(r, "layer", None) is None and allow_unscoped_layer))
    )
    nat_rules = tuple(
        r
        for r in _keep(getattr(config, "nat_rules", ()))
        if (selected_pkg is None or getattr(r, "package", None) == selected_pkg or (getattr(r, "package", None) is None and allow_unscoped_package))
    )

    evidence = evaluate_traffic_scope(config, derived, scope_view, access_rules, nat_rules, _in_domain)
    scope_label = selected_domain or "default"
    return (
        ScopedCheckPointConfig(
            scope_label=scope_label,
            selected_domain=selected_domain,
            selected_package=selected_pkg,
            selected_layer=selected_layer,
            hosts=_keep(getattr(config, "hosts", ())),
            networks=_keep(getattr(config, "networks", ())),
            address_ranges=_keep(getattr(config, "address_ranges", ())),
            dns_domains=_keep(getattr(config, "dns_domains", ())),
            wildcard_addresses=_keep(getattr(config, "wildcard_addresses", ())),
            dynamic_addresses=_keep(getattr(config, "dynamic_addresses", ())),
            updatable_objects=_keep(getattr(config, "updatable_objects", ())),
            groups=_keep(getattr(config, "groups", ())),
            groups_with_exclusion=_keep(getattr(config, "groups_with_exclusion", ())),
            services=_keep(getattr(config, "services", ())),
            service_groups=_keep(getattr(config, "service_groups", ())),
            times=_keep(getattr(config, "times", ())),
            time_groups=_keep(getattr(config, "time_groups", ())),
            security_zones=_keep(getattr(config, "security_zones", ())),
            access_layers=tuple(scope_view.ordered_layers) if scope_view else tuple(layers),
            access_rules=evidence.access_rules,
            nat_rules=evidence.nat_rules,
            traffic_blockers=evidence.blockers,
            excluded_rules=evidence.excluded,
            inline_links=evidence.inline_links,
            unsupported_families=unimplemented_families(config, _in_domain),
            gaia_interfaces=(scope_view.gaia_interfaces if scope_view else tuple(getattr(config, "gaia_interfaces", ()) or ())),
            gaia_static_routes=(scope_view.gaia_static_routes if scope_view else tuple(getattr(config, "gaia_static_routes", ()) or ())),
            selected_gateway=scope_view.scope.gateway_name if scope_view else options.source_gateway,
        ),
        None,
    )


def gateway_choices(config, domain, aliases):
    gateways = [gw for gw in (*getattr(config, "gateways", ()), *getattr(config, "clusters", ()))
                if in_source_domain(gw, domain, aliases)]
    names = [getattr(gw, "name", None) for gw in gateways]
    return sorted({(getattr(gw, "uid", None) if not name or names.count(name) > 1 else name)
                   for gw, name in zip(gateways, names)
                   if getattr(gw, "uid", None) or name})


def propose_source_options(config, options, *, planning_scope="full", domains=None, aliases=None):
    from dataclasses import replace
    if planning_scope not in {"full", "addresses", "services", "objects"}:
        raise ValueError("Unsupported Check Point planning scope")
    domains = available_domains(config) if domains is None else domains
    domain = options.source_domain or (domains[0] if len(domains) == 1 else "default" if not domains else None)
    if planning_scope != "full":
        return replace(options, source_domain=domain)
    aliases = _domain_aliases(config) if aliases is None else aliases
    def matches(item):
        return in_source_domain(item, domain, aliases)
    packages = sorted({p.name for p in getattr(config, "policy_packages", ()) or () if getattr(p, "name", None) and matches(p)})
    layers = sorted({ly.name for ly in getattr(config, "access_layers", ()) or ()
                     if getattr(ly, "name", None) and not getattr(ly, "parent_rule_uid", None) and matches(ly)})
    return replace(options, source_domain=domain,
        policy_package=options.policy_package or (packages[0] if len(packages) == 1 else None),
        access_layer=options.access_layer or (layers[0] if len(layers) == 1 else ALL_PACKAGE_LAYERS if layers else None))
