"""Source-owned Check Point evidence for the two independent migration planners.

A single standalone gateway and flat Drop-cleanup layer are the initial
supported traffic scope. Do not infer missing rules, automatic NAT or
gateway installation applicability from an empty typed collection.
"""
from dataclasses import dataclass


def _ref(value):
    if isinstance(value, str):
        return None, value
    if isinstance(value, dict):
        return value.get("uid"), value.get("name")
    return getattr(value, "uid", None), getattr(value, "name", None)


def _matches(ref, device):
    uid, name = _ref(ref)
    if uid:
        return uid == device.uid and (not name or name == device.name)
    return bool(name and name in {device.name, device.uid})


def install_applicability(targets, gateway, devices, package_targets=(), *, package=False):
    """True, False or None; never fall back to a name after a mismatched UID.

    Cluster membership and implicit group targets are deliberately not inferred.
    """
    if not targets or gateway is None:
        return None
    unknown = False
    for ref in targets:
        uid, name = _ref(ref)
        label = (name or "").strip().casefold()
        # A name-only built-in operand may not collide with a real device.
        if not uid and not any(_matches(ref, device) for device in devices):
            if label == ("all" if package else "any"):
                return True
            if label == "policy targets" and not package:
                result = install_applicability(package_targets, gateway, devices, package=True)
                if result is True:
                    return True
                unknown |= result is None
                continue
        matches = [device for device in devices if _matches(ref, device)]
        if len(matches) != 1:
            unknown = True
        elif matches[0] is gateway:
            return True
    return None if unknown else False


@dataclass(frozen=True)
class TrafficScope:
    access_rules: tuple
    nat_rules: tuple
    blockers: tuple[str, ...]
    excluded: int = 0
    inline_links: tuple[tuple[str, str], ...] = ()


def _inline_links(config, view, access_rules, in_domain):
    """Require a single root with distinct, one-level, explicitly owned children."""
    roots = view.ordered_layers
    entries = (*view.applicable_traversal_entries, *view.excluded_traversal_entries,
               *(entry for entry, _ in view.unresolved_install_on_entries))
    if len(roots) != 1 or not roots[0].uid or not view.completeness.complete:
        return None
    if view.unresolved_install_on_entries or any(entry.source_rule.enabled is not False
                                                for entry in view.excluded_traversal_entries):
        return None
    root = roots[0]
    declared = getattr(view.package, "access_layers", ()) or ()
    if len(declared) != 1 or not _matches(declared[0], root):
        return None
    active = [entry for entry in entries if entry.source_rule.enabled is not False]
    if any(entry.issues or entry.inline_depth not in {0, 1} for entry in active):
        return None
    if len({id(entry.source_rule) for entry in active}) != len(active):
        return None
    parents = [entry for entry in active if getattr(entry.source_rule, "inline_layer", None)]
    if not parents or len(parents) > 16:
        return None
    links = {}
    children = {}
    for parent in parents:
        row = parent.source_rule
        if parent.inline_depth != 0 or parent.layer_uid != root.uid or not row.uid:
            return None
        matches = [layer for layer in getattr(config, "access_layers", ()) if in_domain(layer)
                   and _matches(row.inline_layer, layer)]
        if len(matches) != 1 or not matches[0].uid or matches[0].uid == root.uid:
            return None
        child = matches[0]
        if child.uid in children or row.uid in links:
            return None
        links[row.uid] = child.uid
        children[child.uid] = child
        members = [entry for entry in active if entry.layer_uid == child.uid]
        if not members or any(entry.inline_depth != 1 or entry.parent_rule_uid != row.uid
                              or entry.parent_layer_uid != root.uid or
                              getattr(entry.source_rule, "layer_uid", None) != child.uid or
                              getattr(entry.source_rule, "layer", None) not in {None, child.name} for entry in members):
            return None
    all_layers = (root, *children.values())
    if any(getattr(layer, "firewall", None) is not True or
           getattr(layer, "applications_and_url_filtering", None) is not False for layer in all_layers):
        return None
    cleanups = view.layer_cleanups
    if (len(cleanups) != len(all_layers) or any(
            sum(c.layer_uid == layer.uid and c.status == "explicit" and c.action == "drop" for c in cleanups) != 1
            for layer in all_layers)):
        return None
    if any(entry.layer_uid not in {layer.uid for layer in all_layers}
           or entry.inline_depth == 0 and entry.layer_uid != root.uid
           or entry.inline_depth == 1 and entry.layer_uid not in children for entry in active):
        return None
    if {id(entry.source_rule) for entry in active} != {id(row) for row in access_rules if row.enabled is not False}:
        return None
    return tuple(links.items())


def evaluate_traffic_scope(config, derived, view, access_rules, nat_rules, in_domain):
    reasons = []
    if view is None or view.gateway is None or view.package is None:
        reasons.append("EFFECTIVE_GATEWAY_PACKAGE_REQUIRED")
    gateway = getattr(view, "gateway", None)
    package = getattr(view, "package", None)
    devices = tuple(row for row in (*getattr(config, "gateways", ()), *getattr(config, "clusters", ()))
                    if in_domain(row))
    if gateway is not None and (getattr(gateway, "members", None) is not None
            or any(row is gateway for row in getattr(config, "clusters", ()))):
        reasons.append("CLUSTER_INSTALLATION_SCOPE_UNSUPPORTED")
    package_targets = getattr(package, "installation_targets", None)
    if install_applicability(package_targets, gateway, devices, package=True) is not True:
        reasons.append("PACKAGE_INSTALLATION_TARGET_UNVERIFIED")

    layers = getattr(view, "ordered_layers", ())
    cleanups = getattr(view, "layer_cleanups", ())
    multi = len(layers) > 1
    inline = any(getattr(row, 'inline_layer', None) or getattr(row, 'parent_rule_uid', None)
                 for row in access_rules if row.enabled is not False)
    links = _inline_links(config, view, access_rules, in_domain) if inline and view is not None else None
    if inline and (not links or any(row.enabled is not False for row in nat_rules)):
        reasons.append('INLINE_LAYER_SCOPE_OR_NAT_UNVERIFIED')
    if (not 1 <= len(layers) <= 3 or not links and len(cleanups) != len(layers)
            or any(cleanup.status != "explicit" or cleanup.action != "drop" for cleanup in cleanups)
            or any(getattr(layer, "applications_and_url_filtering", None) is True for layer in layers)
            or len(getattr(package, "access_layers", ()) or ()) != len(layers)):
        reasons.append("EFFECTIVE_SINGLE_DROP_LAYER_UNVERIFIED")
    if multi and (not getattr(getattr(view, "completeness", None), "complete", False)
                  or any(getattr(layer, "firewall", None) is not True
                      or getattr(layer, "applications_and_url_filtering", None) is not False for layer in layers)
                  or any(row.enabled is not False for row in nat_rules)):
        reasons.append("ORDERED_LAYER_NETWORK_ONLY_NO_NAT_REQUIRED")
    if multi:
        declared = tuple(getattr(package, "access_layers", ()) or ())
        if len(declared) != len(layers) or any(
                not getattr(layer, "uid", None) or not _matches(ref, layer) for ref, layer in zip(declared, layers)):
            reasons.append("ORDERED_LAYER_PACKAGE_ORDER_UNVERIFIED")
        if any(not getattr(layer, "uid", None) or sum(cleanup.layer_uid == layer.uid for cleanup in cleanups) != 1
               for layer in layers):
            reasons.append("ORDERED_LAYER_CLEANUP_IDENTITY_UNVERIFIED")
    if inline and not links:
        reasons.append("INLINE_LAYER_REQUIRES_EFFECTIVE_EVALUATION")
    if view is not None:
        missing = getattr(view.completeness, "missing_evidence", ())
        if "broken_policy_structure" in missing or getattr(view.completeness, "incomplete_commands", ()):
            reasons.append("SOURCE_POLICY_STRUCTURE_OR_COLLECTION_INCOMPLETE")
        entries = (*view.applicable_traversal_entries, *view.excluded_traversal_entries,
                   *(entry for entry, _ in view.unresolved_install_on_entries))
        expected = {id(entry.source_rule) for entry in entries if entry.source_rule.enabled is not False}
        actual = {id(row) for row in access_rules if row.enabled is not False}
        if expected != actual or any(entry.issues or (entry.inline_depth and not links) for entry in entries
                                     if entry.source_rule.enabled is not False):
            reasons.append("EFFECTIVE_LAYER_RULE_COVERAGE_UNVERIFIED")
    for family in ("policy", "nat"):
        state = getattr(derived, family + "_completeness", None)
        if state is None or not state.complete or state.unknown:
            reasons.append("SOURCE_" + family.upper() + "_COMPLETENESS_UNVERIFIED")
    # The auto NAT table may contain multiple matching rules. Until effective
    # provenance and precedence are represented, never treat it as manual NAT.
    for owner in (*getattr(config, "hosts", ()), *getattr(config, "networks", ()),
                  *getattr(config, "address_ranges", ()), *devices):
        settings = getattr(owner, "nat_settings", None)
        if in_domain(owner) and settings and (not isinstance(settings, dict) or settings.get("auto-rule") is not False):
            reasons.append("AUTOMATIC_OBJECT_NAT_REQUIRES_RECONCILIATION")
            break
    if any(getattr(row, "automatic", None) is True or getattr(row, "auto_generated", None) is True
           or (getattr(row, "object_type", None) or "").lower() in {"automatic-nat-rule", "auto-nat-rule"}
           for row in nat_rules if row.enabled is not False):
        reasons.append("AUTOMATIC_RULE_PRECEDENCE_UNVERIFIED")

    # A scoped rule with a verified non-applicable installation target is
    # omitted; unknown applicability blocks traffic, not independent objects.
    excluded = 0
    def filter_rules(rows):
        nonlocal excluded
        kept = []
        for row in rows:
            if row.enabled is False:
                kept.append(row)
                continue
            result = install_applicability(row.install_on, gateway, devices, package_targets)
            if result is False:
                excluded += 1
            else:
                kept.append(row)
                if result is None:
                    reasons.append("RULE_INSTALLATION_TARGET_UNVERIFIED")
        return tuple(kept)

    access = filter_rules(access_rules)
    nat = filter_rules(nat_rules)
    if links and excluded:
        reasons.append('INLINE_LAYER_INSTALLATION_SCOPE_UNVERIFIED')
    return TrafficScope(access, nat, tuple(dict.fromkeys(reasons)), excluded, links or ())


def unimplemented_families(source, in_domain):
    families = ("times", "time_groups", "vpn_communities", "vpn_domains", "vtis",
                "gaia_dhcp_servers", "threat_profiles", "threat_rules", "threat_rule_exceptions",
                "https_inspection_rules", "access_roles", "users", "user_groups", "applications",
                "clusters", "gaia_users", "gaia_rba_roles", "gaia_rba_user_assignments")
    return tuple((family, count) for family in families
                 if (count := sum(in_domain(row) for row in getattr(source, family, ()))))
