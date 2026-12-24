"""Read-only Check Point scope selection, install-on, cleanup, and completeness views."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Iterable

from ..model.common import CheckPointObjectReference, CheckPointSourceObject

if TYPE_CHECKING:
    from ..derived import CheckPointDerivedViews
from ..model.gaia import CPGaiaInterface, CPGaiaStaticRoute, CPVTI
from ..model.gateway import CPCluster, CPGateway, CPInteroperableDevice
from ..model.policy import CPAccessLayer, CPPolicyPackage
from ..model.source import CheckPointConfig
from ..models import CheckPointCollectionDiagnostic, collection_status_is_success
from ..relationships.references import CPReferenceIndex, CPReferenceKind, CPResolvedReference
from .nat import CPNATMigrationView, CPNATReference
from .policy import CPPolicyTraversalEntry


@dataclass(frozen=True, slots=True)
class CPScopeSelection:
    domain_uid: str | None = None
    domain_name: str | None = None
    package_uid: str | None = None
    package_name: str | None = None
    gateway_uid: str | None = None
    gateway_name: str | None = None
    gateway_kind: str | None = None
    gaia_gateway: str | None = None


@dataclass(frozen=True, slots=True)
class CPLayerCleanupResolution:
    layer_uid: str | None
    layer_name: str | None
    action: str | None
    status: str


@dataclass(frozen=True, slots=True)
class CPInstallOnResolution:
    applicable: bool | None
    status: str
    matched_target: str | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class CPScopeCompleteness:
    complete: bool
    missing_evidence: tuple[str, ...] = ()
    incomplete_commands: tuple[str, ...] = ()
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class CPScopedPolicyView:
    scope: CPScopeSelection
    package: CPPolicyPackage | None
    gateway: CPGateway | CPCluster | None
    ordered_layers: tuple[CPAccessLayer, ...] = ()
    layer_cleanups: tuple[CPLayerCleanupResolution, ...] = ()
    applicable_traversal_entries: tuple[CPPolicyTraversalEntry, ...] = ()
    excluded_traversal_entries: tuple[CPPolicyTraversalEntry, ...] = ()
    unresolved_install_on_entries: tuple[tuple[CPPolicyTraversalEntry, CPInstallOnResolution], ...] = ()
    applicable_nat_views: tuple[CPNATMigrationView, ...] = ()
    unresolved_nat_views: tuple[tuple[CPNATMigrationView, CPInstallOnResolution], ...] = ()
    gaia_interfaces: tuple[CPGaiaInterface, ...] = ()
    gaia_static_routes: tuple[CPGaiaStaticRoute, ...] = ()
    vtis: tuple[CPVTI, ...] = ()
    completeness: CPScopeCompleteness = CPScopeCompleteness(complete=False)
    issues: tuple[str, ...] = ()


def resolve_layer_cleanup_action(layer: CPAccessLayer) -> CPLayerCleanupResolution:
    """Extract explicit implicit-cleanup-action without synthesizing defaults."""
    raw = layer.implicit_cleanup_action
    if raw is None and isinstance(layer.raw_extra, dict):
        raw = layer.raw_extra.get("implicit-cleanup-action")
    if isinstance(raw, str):
        normalized = raw.strip().lower()
        if normalized in {"accept", "drop"}:
            return CPLayerCleanupResolution(layer.uid, layer.name, normalized, "explicit")
    return CPLayerCleanupResolution(layer.uid, layer.name, None, "unknown")


def _extract_target_ref(item: Any) -> tuple[str | None, str | None, str | None]:
    if isinstance(item, CPNATReference):
        uid = item.resolved_uid or item.uid
        name = item.resolved_name or item.name
        return uid, name, item.reference or uid or name
    if isinstance(item, CheckPointObjectReference):
        return item.uid, item.name, item.uid or item.name
    if isinstance(item, dict):
        uid = item.get("uid")
        name = item.get("name")
        return uid, name, uid or name
    text = str(item) if item not in (None, "") else None
    return None, text, text


def _matches_device(
    uid: str | None,
    name: str | None,
    key: str | None,
    device: CheckPointSourceObject,
) -> bool:
    if device.uid and (uid == device.uid or key == device.uid):
        return True
    if device.name and (name == device.name or key == device.name):
        return True
    return False


def _cluster_members(
    gateway: CPGateway | CPCluster,
    references: CPReferenceIndex,
) -> tuple[CheckPointSourceObject, ...]:
    if not isinstance(gateway, CPCluster) or not gateway.members:
        return ()
    members: list[CheckPointSourceObject] = []
    for member in gateway.members:
        resolved = references.resolve(
            member,
            owner=gateway,
            expected_kinds=(CPReferenceKind.GATEWAY, CPReferenceKind.CLUSTER),
            source_field="members",
        )
        if isinstance(resolved, CPResolvedReference) and resolved.target is not None:
            members.append(resolved.target)
    return tuple(members)


def _gateway_matches_target(
    item: Any,
    *,
    gateway: CPGateway | CPCluster,
    references: CPReferenceIndex,
    owner: Any,
    source_field: str,
) -> tuple[bool, bool]:
    """Return (matched, resolved) for a single target reference against gateway/cluster."""
    uid, name, key = _extract_target_ref(item)
    if not key:
        return False, False

    members = _cluster_members(gateway, references)
    if _matches_device(uid, name, key, gateway):
        return True, True
    if any(_matches_device(uid, name, key, member) for member in members):
        return True, True

    resolved = references.resolve(
        item,
        owner=owner,
        expected_kinds=(
            CPReferenceKind.GATEWAY,
            CPReferenceKind.CLUSTER,
            CPReferenceKind.INTEROPERABLE_DEVICE,
        ),
        source_field=source_field,
    )
    if not isinstance(resolved, CPResolvedReference) or resolved.target is None:
        return False, False
    if resolved.target is gateway or resolved.target in members:
        return True, True
    if _matches_device(resolved.target.uid, resolved.target.name, None, gateway):
        return True, True
    return False, True


def resolve_install_on(
    install_on: Iterable[Any] | None,
    *,
    package: CPPolicyPackage | None,
    gateway: CPGateway | CPCluster,
    references: CPReferenceIndex,
    owner: Any | None = None,
) -> CPInstallOnResolution:
    """Resolve Check Point install-on targets for a selected gateway/cluster fail-closed."""
    targets = tuple(install_on or ())
    if not targets:
        return CPInstallOnResolution(
            None,
            "unresolved",
            reason="Install-on target list is empty or missing.",
        )

    unresolved_reasons: list[str] = []
    matched_targets: list[str] = []

    for item in targets:
        uid, name, key = _extract_target_ref(item)
        label = (name or key or "").strip()
        lowered = label.casefold()
        if not label:
            unresolved_reasons.append("Install-on contains an empty target reference.")
            continue
        if lowered == "any":
            return CPInstallOnResolution(True, "applicable", matched_target="Any")
        if lowered == "policy targets":
            if package is None or not package.installation_targets:
                unresolved_reasons.append(
                    "Install-on uses 'Policy Targets' but package installation-targets is missing or empty."
                )
                continue
            for pkg_target in package.installation_targets:
                _, pkg_name, pkg_key = _extract_target_ref(pkg_target)
                pkg_label = (pkg_name or pkg_key or "").strip()
                if pkg_label.casefold() == "all":
                    return CPInstallOnResolution(
                        True,
                        "applicable",
                        matched_target="Policy Targets (all)",
                    )
                matched, resolved = _gateway_matches_target(
                    pkg_target,
                    gateway=gateway,
                    references=references,
                    owner=package,
                    source_field="installation_targets",
                )
                if matched:
                    matched_targets.append(f"Policy Targets ({pkg_label})")
                elif not resolved:
                    unresolved_reasons.append(
                        f"Package installation target {pkg_label!r} could not be resolved."
                    )
            continue

        matched, resolved = _gateway_matches_target(
            item,
            gateway=gateway,
            references=references,
            owner=owner or package or gateway,
            source_field="install_on",
        )
        if matched:
            matched_targets.append(label)
        elif not resolved:
            unresolved_reasons.append(f"Install-on target {label!r} could not be resolved.")

    if matched_targets:
        return CPInstallOnResolution(True, "applicable", matched_target=matched_targets[0])
    if unresolved_reasons:
        return CPInstallOnResolution(
            None,
            "unresolved",
            reason="; ".join(unresolved_reasons),
        )
    return CPInstallOnResolution(False, "not_applicable")


def _matches_domain(
    item: Any,
    domain_uid: str | None,
    domain_name: str | None,
) -> bool:
    item_uid = getattr(item, "domain_uid", None)
    item_name = getattr(item, "domain", None)
    if domain_uid is None and domain_name is None:
        return item_uid is None and item_name is None
    if domain_uid and item_uid:
        return item_uid == domain_uid
    if domain_uid and item_name and item_uid is None:
        return item_name == domain_name or item_name == domain_uid
    if domain_name and item_name:
        return item_name == domain_name
    if domain_name and item_uid:
        return item_uid == domain_name
    return False


def _select_domain(
    config: CheckPointConfig,
    domain: str | None,
) -> tuple[str | None, str | None, list[str]]:
    issues: list[str] = []
    if domain:
        matches = [
            item for item in config.domains
            if item.uid == domain or item.name == domain
        ]
        if len(matches) == 1:
            return matches[0].uid, matches[0].name or domain, issues
        if len(matches) > 1:
            issues.append(f"Domain selection {domain!r} is ambiguous across multiple domain records.")
            return None, None, issues
        # Fall back to explicit domain identities carried on objects when show-domains was omitted.
        obj_pairs = {
            (getattr(obj, "domain_uid", None), getattr(obj, "domain", None))
            for bucket in (config.policy_packages, config.gateways, config.clusters)
            for obj in bucket
            if getattr(obj, "domain_uid", None) == domain or getattr(obj, "domain", None) == domain
        }
        if len(obj_pairs) == 1:
            uid, name = next(iter(obj_pairs))
            return uid, name or domain, issues
        if len(obj_pairs) > 1:
            issues.append(f"Domain selection {domain!r} matched multiple domain identities.")
            return None, None, issues
        issues.append(f"Selected domain {domain!r} was not found in the source configuration.")
        return None, None, issues

    if len(config.domains) == 1:
        only = config.domains[0]
        return only.uid, only.name, issues
    if len(config.domains) > 1:
        issues.append("Multiple domains exist; explicit domain selection is required.")
        return None, None, issues

    explicit_domains = {
        (getattr(obj, "domain_uid", None), getattr(obj, "domain", None))
        for bucket in (config.policy_packages, config.gateways, config.clusters)
        for obj in bucket
        if getattr(obj, "domain_uid", None) or getattr(obj, "domain", None)
    }
    if len(explicit_domains) == 1:
        uid, name = next(iter(explicit_domains))
        return uid, name, issues
    if len(explicit_domains) > 1:
        issues.append("Multiple domains exist across packages/gateways; explicit domain selection is required.")
        return None, None, issues
    return None, None, issues


def _select_by_uid_or_name(
    items: Iterable[Any],
    selector: str | None,
    *,
    kind_label: str,
) -> tuple[Any | None, list[str]]:
    candidates = tuple(items)
    issues: list[str] = []
    if selector:
        uid_matches = [item for item in candidates if getattr(item, "uid", None) == selector]
        if len(uid_matches) == 1:
            return uid_matches[0], issues
        if len(uid_matches) > 1:
            issues.append(f"Selected {kind_label} UID {selector!r} is ambiguous.")
            return None, issues
        name_matches = [item for item in candidates if getattr(item, "name", None) == selector]
        if len(name_matches) == 1:
            return name_matches[0], issues
        if len(name_matches) > 1:
            issues.append(f"Selected {kind_label} name {selector!r} is ambiguous.")
            return None, issues
        issues.append(f"Selected {kind_label} {selector!r} was not found in the selected domain.")
        return None, issues

    if len(candidates) == 1:
        return candidates[0], issues
    if len(candidates) > 1:
        issues.append(f"Multiple {kind_label}s exist in the selected domain; explicit selection is required.")
        return None, issues
    issues.append(f"No {kind_label} was found in the selected domain.")
    return None, issues


def _gateway_kind(device: Any) -> str | None:
    if isinstance(device, CPCluster):
        return "cluster"
    if isinstance(device, CPInteroperableDevice):
        return "interoperable_device"
    if isinstance(device, CPGateway):
        return "gateway"
    return None


def _collect_scope_layers(
    selected_package: CPPolicyPackage | None,
    derived: CheckPointDerivedViews,
) -> tuple[tuple[CPAccessLayer, ...], tuple[CPAccessLayer, ...], list[str]]:
    if selected_package is None:
        return (), (), []
    ordered_layers: list[CPAccessLayer] = []
    issues: list[str] = []
    for relation in derived.policy_structure.package_layers:
        if relation.package is not selected_package:
            continue
        if relation.layer is None:
            ref = relation.issue.reference if relation.issue else "unknown"
            issues.append(f"Package access layer {ref!r} could not be resolved.")
            continue
        if relation.layer not in ordered_layers:
            ordered_layers.append(relation.layer)

    all_layers: list[CPAccessLayer] = list(ordered_layers)
    inline_by_parent_layer: dict[int, list[CPAccessLayer]] = {}
    for relation in derived.policy_structure.inline_layers:
        if relation.parent_layer is None:
            continue
        if relation.inline_layer is None:
            if relation.parent_layer in all_layers:
                ref = relation.issue.reference if relation.issue else "unknown"
                issues.append(f"Inline layer {ref!r} could not be resolved.")
            continue
        inline_by_parent_layer.setdefault(id(relation.parent_layer), []).append(relation.inline_layer)

    queue = list(ordered_layers)
    seen = {id(layer) for layer in ordered_layers}
    while queue:
        current = queue.pop(0)
        for child in inline_by_parent_layer.get(id(current), ()):
            if id(child) not in seen:
                seen.add(id(child))
                all_layers.append(child)
                queue.append(child)

    return tuple(ordered_layers), tuple(all_layers), issues


def _diagnostic_matches_scope(
    diag: CheckPointCollectionDiagnostic,
    scope: CPScopeSelection,
    scope_layer_uids: set[str],
    scope_layer_names: set[str],
) -> bool:
    if (diag.domain_uid or diag.domain or diag.domain_name) and not _matches_domain(
        diag, scope.domain_uid, scope.domain_name
    ):
        return False
    diag_pkg = diag.package_uid or diag.package or diag.package_name
    if diag_pkg and scope.package_uid and diag_pkg not in {scope.package_uid, scope.package_name}:
        return False
    if diag_pkg and not scope.package_uid and scope.package_name and diag_pkg != scope.package_name:
        return False
    diag_layer = diag.layer_uid or diag.layer or diag.layer_name
    if diag_layer and (scope_layer_uids or scope_layer_names):
        if diag_layer not in scope_layer_uids and diag_layer not in scope_layer_names:
            return False
    if diag.gateway:
        gw_ids = {v for v in (scope.gateway_uid, scope.gateway_name, scope.gaia_gateway) if v}
        if gw_ids and diag.gateway not in gw_ids:
            return False
    return True


def _associate_gaia(
    config: CheckPointConfig,
    derived: CheckPointDerivedViews,
    gateway: CPGateway | CPCluster | None,
    gaia_gateway: str | None,
) -> tuple[tuple[CPGaiaInterface, ...], tuple[CPGaiaStaticRoute, ...], tuple[CPVTI, ...], str | None, list[str]]:
    issues: list[str] = []
    def same_domain(item: Any) -> bool:
        if gateway is None:
            return True
        if gateway.domain_uid and item.domain_uid:
            return gateway.domain_uid == item.domain_uid
        if gateway.domain_uid:
            return False
        if gateway.domain and item.domain:
            return gateway.domain == item.domain
        if gateway.domain:
            return False
        return True

    members = _cluster_members(gateway, derived.references) if gateway is not None else ()
    candidate_ids = {
        value for item in ((gateway,) if gateway is not None else ()) + members
        for value in (item.uid, item.name) if value
    }
    if gaia_gateway:
        if gateway is not None and gaia_gateway not in candidate_ids:
            issues.append(f"Gaia identity {gaia_gateway!r} is not the selected gateway or one of its cluster members.")
            return (), (), (), None, issues
        matches = lambda item: gaia_gateway in {item.gateway, item.gateway_uid, item.cluster_member, getattr(item, "local_device", None)}
        ifaces = tuple(item for item in config.gaia_interfaces if same_domain(item) and matches(item))
        routes = tuple(item for item in config.gaia_static_routes if same_domain(item) and matches(item))
        vtis = tuple(item for item in config.vtis if same_domain(item) and matches(item))
        if not ifaces and not routes and not vtis:
            issues.append(f"No Gaia records matched gaia_gateway {gaia_gateway!r}.")
        return ifaces, routes, vtis, gaia_gateway, issues

    matched_ifaces = tuple(
        item for item in config.gaia_interfaces
        if same_domain(item) and (item.gateway in candidate_ids or item.gateway_uid in candidate_ids or item.cluster_member in candidate_ids)
    )
    matched_routes = tuple(
        item for item in config.gaia_static_routes
        if same_domain(item) and (item.gateway in candidate_ids or item.gateway_uid in candidate_ids or item.cluster_member in candidate_ids)
    )
    matched_vtis = tuple(
        item for item in config.vtis
        if same_domain(item) and (item.gateway in candidate_ids or item.gateway_uid in candidate_ids or item.cluster_member in candidate_ids or item.local_device in candidate_ids)
    )

    if matched_ifaces or matched_routes or matched_vtis:
        explicit_gw_names = sorted({
            item.cluster_member or item.gateway or getattr(item, "local_device", None)
            for item in (*matched_ifaces, *matched_routes, *matched_vtis)
            if item.cluster_member or item.gateway or getattr(item, "local_device", None)
        })
        if len(explicit_gw_names) > 1:
            issues.append(
                f"Multiple Gaia gateway sources matched cluster {gateway.name or gateway.uid!r}: {', '.join(explicit_gw_names)}; specify gaia_gateway explicitly."
            )
            return (), (), (), None, issues
        resolved_gaia = explicit_gw_names[0] if explicit_gw_names else (gateway.name or gateway.uid)
        if isinstance(gateway, CPCluster):
            issues.append(
                "Selected gateway is a ClusterXL object; verify ClusterXL virtual IPs vs. collected Gaia member interface addresses."
            )
        return matched_ifaces, matched_routes, matched_vtis, resolved_gaia, issues

    distinct_gaia_gateways = {
        item.gateway or item.gateway_uid or item.cluster_member
        for item in (*config.gaia_interfaces, *config.gaia_static_routes, *config.vtis)
        if item.gateway or item.gateway_uid or item.cluster_member
    }
    if gateway is None and len(distinct_gaia_gateways) == 1:
        identity = next(iter(distinct_gaia_gateways))
        return _associate_gaia(config, derived, gateway, identity)
    if len(distinct_gaia_gateways) > 1:
        issues.append("Multiple Gaia device identities exist; select one explicitly.")
    elif config.gaia_interfaces or config.gaia_static_routes or config.vtis:
        issues.append("Gaia evidence has no verified gateway or cluster-member association.")
    return (), (), (), None, issues


def build_scoped_view(
    config: CheckPointConfig,
    derived: CheckPointDerivedViews,
    *,
    domain: str | None = None,
    package: str | None = None,
    gateway: str | None = None,
    gaia_gateway: str | None = None,
    collection: tuple[CheckPointCollectionDiagnostic, ...] = (),
) -> CPScopedPolicyView:
    """Build a fail-closed, domain/package/gateway-scoped Check Point policy & NAT view."""
    issues: list[str] = []
    domain_uid, domain_name, domain_issues = _select_domain(config, domain)
    issues.extend(domain_issues)

    selected_package: CPPolicyPackage | None = None
    selected_gateway: CPGateway | CPCluster | None = None
    if not domain_issues:
        pkg_candidates = [
            item for item in config.policy_packages
            if _matches_domain(item, domain_uid, domain_name)
        ]
        selected_package, pkg_issues = _select_by_uid_or_name(
            pkg_candidates, package, kind_label="policy package"
        )
        issues.extend(pkg_issues)

        gw_candidates = [
            item for item in (*config.gateways, *config.clusters)
            if _matches_domain(item, domain_uid, domain_name)
        ]
        selected_gateway, gw_issues = _select_by_uid_or_name(
            gw_candidates, gateway, kind_label="gateway"
        )
        issues.extend(gw_issues)

    ordered_layers, all_scope_layers, layer_issues = _collect_scope_layers(selected_package, derived)
    issues.extend(layer_issues)
    layer_cleanups = tuple(resolve_layer_cleanup_action(layer) for layer in all_scope_layers)

    scope_layer_uids = {layer.uid for layer in all_scope_layers if layer.uid}
    scope_layer_names = {layer.name for layer in all_scope_layers if layer.name}

    applicable_entries: list[CPPolicyTraversalEntry] = []
    excluded_entries: list[CPPolicyTraversalEntry] = []
    unresolved_entries: list[tuple[CPPolicyTraversalEntry, CPInstallOnResolution]] = []

    if selected_package is not None:
        pkg_uid = selected_package.uid
        pkg_name = selected_package.name
        for entry in derived.policy_traversal.entries:
            entry_domain = entry.domain
            if (domain_uid or domain_name) and entry_domain not in {domain_uid, domain_name}:
                continue
            if pkg_uid and entry.package_uid and entry.package_uid != pkg_uid:
                continue
            if not entry.package_uid and pkg_name and entry.package_name and entry.package_name != pkg_name:
                continue
            if entry.package_uid is None and entry.package_name is None:
                continue
            if selected_gateway is None:
                unresolved_entries.append((
                    entry,
                    CPInstallOnResolution(None, "unresolved", reason="No gateway selected for install-on resolution."),
                ))
                continue
            res = resolve_install_on(
                entry.source_rule.install_on,
                package=selected_package,
                gateway=selected_gateway,
                references=derived.references,
                owner=entry.source_rule,
            )
            if res.status == "applicable":
                applicable_entries.append(entry)
            elif res.status == "not_applicable":
                excluded_entries.append(entry)
            else:
                unresolved_entries.append((entry, res))

    applicable_nat: list[CPNATMigrationView] = []
    unresolved_nat: list[tuple[CPNATMigrationView, CPInstallOnResolution]] = []
    for nat_view in derived.nat.effective_views:
        if (domain_uid or domain_name) and nat_view.domain not in {domain_uid, domain_name}:
            continue
        if selected_package is not None:
            if nat_view.package_uid and selected_package.uid and nat_view.package_uid != selected_package.uid:
                continue
            if (
                not nat_view.package_uid
                and nat_view.package_name
                and selected_package.name
                and nat_view.package_name != selected_package.name
            ):
                continue
        if nat_view.source_kind == "automatic_object_settings" and not nat_view.install_on:
            applicable_nat.append(nat_view)
            continue
        if selected_gateway is None:
            unresolved_nat.append((
                nat_view,
                CPInstallOnResolution(None, "unresolved", reason="No gateway selected for NAT install-on resolution."),
            ))
            continue
        nat_res = resolve_install_on(
            nat_view.install_on,
            package=selected_package,
            gateway=selected_gateway,
            references=derived.references,
        )
        if nat_res.status == "applicable":
            applicable_nat.append(nat_view)
        elif nat_res.status == "unresolved":
            unresolved_nat.append((nat_view, nat_res))

    gaia_ifaces, gaia_routes, vtis, resolved_gaia_gw, gaia_issues = _associate_gaia(
        config, derived, selected_gateway, gaia_gateway
    )
    issues.extend(gaia_issues)

    scope = CPScopeSelection(
        domain_uid=domain_uid,
        domain_name=domain_name,
        package_uid=selected_package.uid if selected_package else None,
        package_name=selected_package.name if selected_package else None,
        gateway_uid=selected_gateway.uid if selected_gateway else None,
        gateway_name=selected_gateway.name if selected_gateway else None,
        gateway_kind=_gateway_kind(selected_gateway),
        gaia_gateway=resolved_gaia_gw,
    )

    relevant_commands = {
        "show-packages",
        "show-access-layers",
        "show-access-rulebase",
        "show-nat-rulebase",
        "show-gateways-and-servers",
        "show-simple-gateways",
        "show-simple-clusters",
        "gaia/show-configuration",
        "gaia/confd-initial",
    }
    diagnostics = collection or derived.collection_incomplete
    incomplete_commands = sorted({
        diag.command
        for diag in diagnostics
        if diag.command in relevant_commands
        and (not diag.complete or not collection_status_is_success(diag.status))
        and _diagnostic_matches_scope(diag, scope, scope_layer_uids, scope_layer_names)
    })

    missing_evidence: list[str] = []
    if selected_package is None:
        missing_evidence.append("missing_package")
    if selected_gateway is None:
        missing_evidence.append("missing_gateway")
    if layer_issues:
        missing_evidence.append("broken_policy_structure")
    for cleanup in layer_cleanups:
        if cleanup.status != "explicit":
            label = cleanup.layer_uid or cleanup.layer_name or "unnamed"
            missing_evidence.append(f"unknown_layer_cleanup:{label}")
    if unresolved_entries or unresolved_nat:
        missing_evidence.append("unresolved_install_on")
    if not gaia_ifaces:
        missing_evidence.append("missing_gaia_interfaces")
    if not gaia_routes:
        missing_evidence.append("missing_gaia_routes")

    completeness_issues = list(issues)
    for cmd in incomplete_commands:
        completeness_issues.append(f"Incomplete collection diagnostic for {cmd}.")

    completeness = CPScopeCompleteness(
        complete=not missing_evidence and not incomplete_commands and not domain_issues and not layer_issues,
        missing_evidence=tuple(dict.fromkeys(missing_evidence)),
        incomplete_commands=tuple(incomplete_commands),
        issues=tuple(dict.fromkeys(completeness_issues)),
    )

    return CPScopedPolicyView(
        scope=scope,
        package=selected_package,
        gateway=selected_gateway,
        ordered_layers=ordered_layers,
        layer_cleanups=layer_cleanups,
        applicable_traversal_entries=tuple(applicable_entries),
        excluded_traversal_entries=tuple(excluded_entries),
        unresolved_install_on_entries=tuple(unresolved_entries),
        applicable_nat_views=tuple(applicable_nat),
        unresolved_nat_views=tuple(unresolved_nat),
        gaia_interfaces=gaia_ifaces,
        gaia_static_routes=gaia_routes,
        vtis=vtis,
        completeness=completeness,
        issues=tuple(dict.fromkeys(issues)),
    )


__all__ = [
    "CPInstallOnResolution",
    "CPLayerCleanupResolution",
    "CPScopeCompleteness",
    "CPScopeSelection",
    "CPScopedPolicyView",
    "build_scoped_view",
    "resolve_install_on",
    "resolve_layer_cleanup_action",
]
