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
    if (not 1 <= len(layers) <= 3 or len(cleanups) != len(layers)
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
                not layer.uid or not _matches(ref, layer) for ref, layer in zip(declared, layers)):
            reasons.append("ORDERED_LAYER_PACKAGE_ORDER_UNVERIFIED")
        if any(not layer.uid or sum(cleanup.layer_uid == layer.uid for cleanup in cleanups) != 1
               for layer in layers):
            reasons.append("ORDERED_LAYER_CLEANUP_IDENTITY_UNVERIFIED")
    if any(getattr(row, "inline_layer", None) or getattr(row, "parent_rule_uid", None)
           for row in access_rules if row.enabled is not False):
        reasons.append("INLINE_LAYER_REQUIRES_EFFECTIVE_EVALUATION")
    if view is not None:
        missing = getattr(view.completeness, "missing_evidence", ())
        if "broken_policy_structure" in missing or getattr(view.completeness, "incomplete_commands", ()):
            reasons.append("SOURCE_POLICY_STRUCTURE_OR_COLLECTION_INCOMPLETE")
        entries = (*view.applicable_traversal_entries, *view.excluded_traversal_entries,
                   *(entry for entry, _ in view.unresolved_install_on_entries))
        expected = {id(entry.source_rule) for entry in entries if entry.source_rule.enabled is not False}
        actual = {id(row) for row in access_rules if row.enabled is not False}
        if expected != actual or any(entry.issues or entry.inline_depth for entry in entries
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
    return TrafficScope(access, nat, tuple(dict.fromkeys(reasons)), excluded)


def unimplemented_families(source, in_domain):
    families = ("times", "time_groups", "vpn_communities", "vpn_domains", "vtis",
                "gaia_dhcp_servers", "threat_profiles", "threat_rules", "threat_rule_exceptions",
                "https_inspection_rules", "access_roles", "users", "user_groups", "applications",
                "clusters", "gaia_users", "gaia_rba_roles", "gaia_rba_user_assignments")
    return tuple((family, count) for family in families
                 if (count := sum(in_domain(row) for row in getattr(source, family, ()))))
