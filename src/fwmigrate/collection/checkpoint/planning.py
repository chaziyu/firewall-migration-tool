"""Check Point selector planning, scope resolution, and completeness evaluation."""

from __future__ import annotations

import re

from fwmigrate.vendors.checkpoint.models import (
    CollectionStatus as CPStatus,
    collection_status_is_success,
)

from ..contracts import CollectionStatus


def inventory_object(bundle, command, identity, domain=None):
    if not bundle or not identity:
        return None
    matches = [
        item for response in bundle.responses if response.command == command
        and (domain is None or response.domain in (None, domain) or response.domain_uid == domain or response.domain_name == domain)
        for item in response.data.get("objects", response.data.get("threat-layers", []))
        if isinstance(item, dict) and identity in {item.get("uid"), item.get("name")}
    ]
    return matches[0] if len(matches) == 1 else None


def normalize_domain_type(raw_type):
    if not raw_type:
        return None
    normalized = str(raw_type).strip().casefold().replace(" ", "-").replace("_", "-")
    if normalized in {"mds", "multi-domain-server", "system-domain"}:
        return "mds"
    if normalized == "global-domain":
        return "global-domain"
    if normalized in {"domain", "data-domain"}:
        return "domain"
    return normalized


def classify_environment(domain_type, *, has_domains):
    if domain_type == "mds":
        return "mds"
    if domain_type == "global-domain":
        return "global-domain"
    if has_domains or domain_type == "domain":
        return "domain"
    return "standalone"


def sync_selected_uids(bundle, options):
    if options.get("package") and not bundle.selected_package_uid:
        pkg = inventory_object(bundle, "show-packages", options["package"], domain=options.get("domain"))
        if pkg:
            bundle.selected_package_uid = pkg.get("uid")
    if options.get("layer") and not bundle.selected_access_layer_uid:
        layer = inventory_object(bundle, "show-access-layers", options["layer"], domain=options.get("domain"))
        if layer:
            bundle.selected_access_layer_uid = layer.get("uid")
    if options.get("gateway") and not bundle.selected_gateway_uid:
        gw = inventory_object(bundle, "show-gateways-and-servers", options["gateway"], domain=options.get("domain"))
        if gw:
            bundle.gateway_uid = gw.get("uid")
            bundle.selected_gateway_uid = gw.get("uid")


def plan_selectors(command, spec, bundle, options):
    if command == "show-domains":
        return [] if options["domain"] else [None]
    if spec.scope_type == "GLOBAL" and command != "show-domains":
        selected = inventory_object(bundle, "show-domains", options["domain"])
        is_global = (selected and str(selected.get("type", "")).casefold() == "global-domain") or (
            bundle.domain_type == "global-domain" and options.get("domain") == (bundle.domain_name or bundle.domain)
        )
        if not is_global:
            return []
    if spec.scope_type != "GLOBAL" and not options.get("domain"):
        if options.get("_domain_ambiguous") or options.get("_domain_unknown"):
            return []
    if command == "show-threat-rulebase":
        packages = [item for response in bundle.responses if response.command == "show-packages"
                    and (not options.get("domain") or response.domain in (None, options["domain"]))
                    for item in response.data.get("objects", []) if isinstance(item, dict)
                    and (not options.get("package") or options["package"] in {item.get("uid"), item.get("name")})]
        references = [ref for package in packages for ref in package.get("threat-layers", [])]
        by_uid = {item.get("uid"): item for response in bundle.responses if response.command == "show-threat-layers"
                  for item in response.data.get("threat-layers", []) if isinstance(item, dict) and item.get("uid")}
        selectors = []
        for reference in references:
            layer = reference if isinstance(reference, dict) else by_uid.get(reference, {})
            name = layer.get("name") or layer.get("uid")
            if name and not any(existing.get("name") == name for existing in selectors):
                selectors.append({"name": name, "_layer_uid": layer.get("uid")})
        if not selectors and not options.get("package"):
            selectors = [{"name": item.get("name") or item.get("uid"), "_layer_uid": item.get("uid")}
                         for response in bundle.responses if response.command == "show-threat-layers"
                         for item in response.data.get("threat-layers", [])
                         if isinstance(item, dict) and (item.get("name") or item.get("uid"))]
        return selectors
    if command == "show-threat-rule-exception-rulebase":
        selectors = []
        for response in bundle.responses:
            if response.command != "show-threat-rulebase" or not response.layer:
                continue
            from fwmigrate.vendors.checkpoint.rulebase import flatten_rulebase
            for rule, _section in flatten_rulebase(response.data.get("rulebase", [])):
                if not isinstance(rule, dict) or rule.get("type") in {"threat-section", "access-section"}:
                    continue
                rule_name = rule.get("uid") or rule.get("name") or rule.get("rule-number")
                if rule_name is not None:
                    selectors.append({"name": response.layer, "rule_name": rule_name,
                                      "_layer_uid": response.layer_uid, "_rule_uid": rule.get("uid")})
        return selectors
    if command == "show-https-rulebase":
        packages = [item for response in bundle.responses if response.command == "show-packages"
                    and (not options.get("domain") or response.domain in (None, options["domain"]))
                    for item in response.data.get("objects", []) if isinstance(item, dict)
                    and (not options.get("package") or options["package"] in {item.get("uid"), item.get("name")})]
        https_refs = [ref for package in packages for ref in (package.get("https-inspection-layers") or package.get("https-layers") or [])]
        selectors = []
        for ref in https_refs:
            if isinstance(ref, dict):
                name = ref.get("name") or ref.get("uid")
                if name and not any(existing.get("name") == name for existing in selectors):
                    selectors.append({"name": name, "_layer_uid": ref.get("uid")})
            elif isinstance(ref, str) and ref:
                if not any(existing.get("name") == ref for existing in selectors):
                    selectors.append({"name": ref, "_layer_uid": ref})
        return selectors or [None]
    if spec.scope_type == "PACKAGE":
        selected = options["package"]
        inventory_command, selector_key = "show-packages", "package"
    elif spec.scope_type == "ACCESS_LAYER":
        selected = options["layer"]
        inventory_command, selector_key = "show-access-layers", "name"
    else:
        return [None]
    if selected:
        if spec.scope_type == "PACKAGE":
            pkg_responses = [r for r in bundle.responses if r.command == "show-packages"]
            if pkg_responses and all(collection_status_is_success(r.collection_status) for r in pkg_responses):
                if not inventory_object(bundle, "show-packages", selected, domain=options.get("domain")):
                    return []
        if spec.scope_type == "ACCESS_LAYER" and options.get("package"):
            package = inventory_object(bundle, "show-packages", options["package"], domain=options.get("domain"))
            layer = inventory_object(bundle, inventory_command, selected, domain=options.get("domain"))
            references = package.get("access-layers", package.get("access_layers", [])) if package else []
            identities = {selected}
            if layer:
                identities.update(value for value in (layer.get("uid"), layer.get("name")) if value)
            if not isinstance(references, list) or not any(
                (reference in identities if isinstance(reference, str) else
                 isinstance(reference, dict) and bool(identities & {reference.get("uid"), reference.get("name")}))
                for reference in references
            ):
                return []
        return [(selector_key, selected)]
    if spec.scope_type == "ACCESS_LAYER" and options["package"]:
        package = inventory_object(bundle, "show-packages", options["package"], domain=options.get("domain"))
        references = package.get("access-layers", package.get("access_layers", [])) if package else []
        layers = [item for response in bundle.responses if response.command == "show-access-layers"
                  for item in response.data.get("objects", []) if isinstance(item, dict)]
        by_uid = {item.get("uid"): item.get("name") for item in layers if item.get("uid") and item.get("name")}
        selectors = []
        complete = bool(references)
        for reference in references if isinstance(references, list) else []:
            if isinstance(reference, dict):
                name = reference.get("name") or by_uid.get(reference.get("uid"))
            else:
                name = reference if any(item.get("name") == reference for item in layers) else by_uid.get(reference)
            if name and (selector_key, name) not in selectors:
                selectors.append((selector_key, name))
            elif not name:
                complete = False
        if selectors and complete:
            return selectors
        return []
    return [
        (selector_key, item["name"])
        for response in bundle.responses if response.command == inventory_command
        for item in response.data.get("objects", response.data.get("threat-layers", []))
        if isinstance(item, dict) and item.get("name")
    ]


def response_scope(spec, options, selector=None, bundle=None):
    scope = {}
    selected_domain = options["domain"] or None
    domain_obj = inventory_object(bundle, "show-domains", selected_domain)
    if spec.scope_type != "GLOBAL" or (spec.command != "show-domains" and options.get("domain")):
        scope["domain"] = selected_domain
        if domain_obj:
            scope.update(domain_uid=domain_obj.get("uid"), domain_name=domain_obj.get("name"),
                         domain_type=domain_obj.get("type"))
        elif bundle and selected_domain and selected_domain == (bundle.selected_domain or bundle.domain_name or bundle.domain):
            scope.update(domain_uid=bundle.selected_domain_uid or bundle.domain_uid,
                         domain_name=bundle.domain_name, domain_type=bundle.domain_type)
    if spec.scope_type == "PACKAGE":
        selected = (selector[1] if selector else options["package"]) or None
        package = inventory_object(bundle, "show-packages", selected)
        scope.update(package=selected, package_uid=package.get("uid") if package else None,
                     package_name=package.get("name") if package else None)
    elif spec.scope_type == "ACCESS_LAYER":
        selected = (selector[1] if selector else options["layer"]) or None
        layer = inventory_object(bundle, "show-access-layers", selected)
        scope.update(layer=selected, layer_uid=layer.get("uid") if layer else None,
                     layer_name=layer.get("name") if layer else None)
        if options.get("package"):
            package = inventory_object(bundle, "show-packages", options["package"])
            scope.update(package=options["package"], package_uid=package.get("uid") if package else None,
                         package_name=package.get("name") if package else None)
    elif spec.scope_type in {"THREAT_LAYER", "THREAT_EXCEPTION"}:
        selected = selector.get("name") if isinstance(selector, dict) else None
        layer = inventory_object(bundle, "show-threat-layers", selected)
        scope.update(layer=selected, layer_uid=(selector.get("_layer_uid") if isinstance(selector, dict) else None) or (layer.get("uid") if layer else None),
                     layer_name=selected)
        if options.get("package"):
            package = inventory_object(bundle, "show-packages", options["package"])
            scope.update(package=options["package"], package_uid=package.get("uid") if package else None,
                         package_name=package.get("name") if package else None)
        if isinstance(selector, dict):
            scope["parent_rule_uid"] = selector.get("_rule_uid")
    if options.get("gateway"):
        gateway = inventory_object(bundle, "show-gateways-and-servers", options["gateway"])
        scope["gateway"] = options["gateway"]
        if gateway:
            scope["gateway_uid"] = gateway.get("uid")
    return scope


def is_operation_required(command, spec, bundle, options):
    if options.get("_domain_ambiguous") or options.get("_domain_unknown"):
        return spec.required
    if bundle.domain_type == "global-domain":
        if command in {"show-gateways-and-servers", "show-nat-rulebase"}:
            return False
        if command == "show-global-assignments":
            return True
    if options.get("package"):
        pkg = inventory_object(bundle, "show-packages", options["package"], domain=options.get("domain"))
        if pkg:
            if command == "show-access-rulebase":
                return pkg.get("access", True) is not False or bool(pkg.get("access-layers"))
            if command == "show-nat-rulebase":
                return pkg.get("nat-policy", True) is not False
            if command == "show-threat-rulebase":
                return bool(pkg.get("threat-prevention") or pkg.get("threat-layers"))
            if command == "show-https-rulebase":
                return bool(pkg.get("https-inspection"))
    return spec.required


def determine_collection_status(collector, bundle, parts, options):
    if options.get("_domain_ambiguous") or options.get("_domain_unknown"):
        usable = any(part.count for part in parts if part.name != "show-domains")
        return CollectionStatus.PARTIAL if usable else CollectionStatus.FAILED

    records = list(bundle.collection_completeness.values())
    usable_data = any(
        (part.count or 0) > 0 and part.complete for part in parts
    ) or any(
        collection_status_is_success(rec.status) and rec.complete for rec in records
    )

    failed = False
    for rec in records:
        spec = collector.command_registry.get(rec.command)
        is_required = collector._is_operation_required(rec.command, spec, bundle, options) if spec else False
        if rec.status == CPStatus.UNSUPPORTED_COMMAND:
            if is_required:
                failed = True
            continue
        if not rec.complete or not collection_status_is_success(rec.status):
            if is_required or rec.status in {
                CPStatus.API_ERROR,
                CPStatus.PERMISSION_DENIED,
                CPStatus.TRANSPORT_ERROR,
                CPStatus.ERROR,
            }:
                failed = True

    for gaia in bundle.gaia_responses:
        g_status = gaia.get("collection_status")
        try:
            normalized = CPStatus(g_status)
        except (TypeError, ValueError):
            failed = True
            continue
        if normalized == CPStatus.UNSUPPORTED_COMMAND:
            continue
        if not collection_status_is_success(normalized):
            failed = True

    if failed:
        has_usable_payload = any((part.count or 0) > 0 for part in parts)
        return CollectionStatus.PARTIAL if has_usable_payload else CollectionStatus.FAILED
    return CollectionStatus.SUCCESS if usable_data else CollectionStatus.FAILED


def build_coverage_report(bundle, unresolved_uids):
    unsupported = sorted({
        rec.command for rec in bundle.collection_completeness.values()
        if rec.status == CPStatus.UNSUPPORTED_COMMAND
    })
    missing_sections = sorted({
        rec.command for rec in bundle.collection_completeness.values()
        if not rec.complete and rec.status != CPStatus.UNSUPPORTED_COMMAND
    })
    consistency_issues = sorted({
        rec.error_message for rec in bundle.collection_completeness.values()
        if rec.error_message and "total" in rec.error_message.lower()
    })
    return {
        "environment": bundle.collection_scope,
        "api_version": bundle.api_version,
        "management_release": bundle.management_release,
        "unresolved_dependencies": list(unresolved_uids),
        "unsupported_commands": unsupported,
        "missing_sections": missing_sections,
        "consistency_issues": consistency_issues,
    }


def supports_api_version(actual, minimum):
    if not actual or not minimum:
        return False

    def parts(value):
        match = re.search(r"\d+(?:\.\d+)*", str(value))
        return tuple(int(piece) for piece in match.group(0).split(".")) if match else ()

    version, required = parts(actual), parts(minimum)
    width = max(len(version), len(required))
    return bool(version and required and version + (0,) * (width - len(version)) >= required + (0,) * (width - len(required)))


def operation_key(command, scope):
    identity = "|".join(
        f"{key}={scope[key]}"
        for key in ("domain_uid", "domain", "package_uid", "package", "layer_uid", "layer", "parent_rule_uid", "gateway_uid", "gateway")
        if scope.get(key)
    )
    return f"{command}|{identity}" if identity else command
