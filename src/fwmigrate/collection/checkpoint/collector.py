"""Check Point Management API and optional Gaia SSH collector."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from fwmigrate.extraction.sanitize import sanitize_raw_text, sanitize_source_attributes
from fwmigrate.vendors.checkpoint.models import (
    CheckPointExportBundle,
    CollectionCompletenessRecord,
    CollectionStatus as CPStatus,
    collection_status_is_success,
)
from fwmigrate.vendors.checkpoint.gaia_commands import (
    GAIA_COMMAND_REGISTRY,
    is_gaia_command_supported,
)
from fwmigrate.vendors.checkpoint.r81_commands import (
    R81_COMMAND_REGISTRY,
    infer_release_from_api_version,
    is_command_supported_for_version,
)

from ..contracts import CollectedSource, CollectionError, CollectionPart, CollectionStatus

from .authentication import close_session, open_session, validate_options
from .client import (
    _classify_gaia_output,
    _default_api_session_factory,
    _default_gaia_connection_factory,
)
from .snapshot import (
    _collection_stats,
    _collector_version,
    _domain_inventory,
    _gaia_hostname,
)


_GAIA_EVIDENCE_COMMANDS = (
    ("gaia/show-route-static-all", "show route static all"),
    ("gaia/show-ipv6-route-static-all", "show ipv6 route static all"),
    ("gaia/show-dhcp-server-all", "show dhcp server all"),
    ("gaia/show-dhcp-server-status", "show dhcp server status"),
    ("gaia/show-dhcp-server-subnets", "show dhcp server subnets"),
    ("gaia/show-users", "show users"),
    ("gaia/show-rba-all", "show rba all"),
    ("gaia/show-rba-roles", "show rba roles"),
    ("gaia/show-rba-users", "show rba users"),
    ("gaia/show-vpn-tunnels", "show vpn tunnels"),
)



class CheckPointCollector:
    vendor_id = "checkpoint"
    method = "management-api"
    fields = (
        {"name": "host", "label": "Management HTTPS host", "type": "text", "required": True},
        {"name": "port", "label": "HTTPS port", "type": "number", "required": True, "default": 443},
        {"name": "username", "label": "Username", "type": "text", "required": True},
        {"name": "password", "label": "Password", "type": "password", "required": True},
        {"name": "domain", "label": "Domain", "type": "text", "required": False},
        {"name": "package", "label": "Policy package", "type": "text", "required": False},
        {"name": "layer", "label": "Access layer", "type": "text", "required": False},
        {"name": "gateway", "label": "Gateway", "type": "text", "required": False},
        {"name": "gaia_member", "label": "Gaia cluster member", "type": "text", "required": False},
        {"name": "gaia_host", "label": "Gaia SSH host (optional)", "type": "text", "required": False},
        {"name": "gaia_port", "label": "Gaia SSH port", "type": "number", "required": False, "default": 22},
        {"name": "gaia_username", "label": "Gaia username", "type": "text", "required": False},
        {"name": "gaia_password", "label": "Gaia password", "type": "password", "required": False},
        {"name": "gaia_key_file", "label": "Gaia SSH key file (optional)", "type": "text", "required": False},
        {"name": "ca_bundle", "label": "Custom CA certificate bundle (optional)", "type": "text", "required": False},
    )


    def __init__(self, api_session_factory=None, gaia_connection_factory=None, command_registry=None):
        self.api_session_factory = _default_api_session_factory if api_session_factory is None else api_session_factory
        self.gaia_connection_factory = _default_gaia_connection_factory if gaia_connection_factory is None else gaia_connection_factory
        self.command_registry = R81_COMMAND_REGISTRY if command_registry is None else command_registry

    def validate_options(self, connection):
        return validate_options(connection)

    def _open(self, options):
        return open_session(self.api_session_factory, options)

    def _reauth_session(self, options):
        session, _base = self._open(options)
        return session

    @staticmethod
    def _close(session, base):
        return close_session(session, base)

    def test_connection(self, options):
        session, base = self._open(options)
        self._close(session, base)

    def collect(self, options, progress_callback=None, cancel_check=None):
        session, base = self._open(options)
        bundle = CheckPointExportBundle(selected_domain=options["domain"] or None,
                                       selected_package=options["package"] or None,
                                       selected_access_layer=options["layer"] or None,
                                       selected_gateway=options["gateway"] or None,
                                       management_server=options["host"],
                                       api_version=getattr(session, "_fwmigrate_api_version", None),
                                       management_release=infer_release_from_api_version(getattr(session, "_fwmigrate_api_version", None)),
                                       collector_version=_collector_version(),
                                       collection_timestamp=datetime.now(timezone.utc).isoformat(),
                                       requested_scope={key: options[key] or None for key in ("domain", "package", "layer", "gateway")})
        parts = []
        layer_states = {}
        try:
            login_domain = getattr(session, "_fwmigrate_domain", {})
            bundle.domain_uid = login_domain.get("uid")
            bundle.domain_name = login_domain.get("name")
            bundle.domain_type = self._normalize_domain_type(login_domain.get("domain-type") or login_domain.get("type"))
            bundle.read_only_session = getattr(session, "_fwmigrate_read_only", None)
            bundle.selected_domain_uid = bundle.domain_uid if options["domain"] else None
            if options["domain"]:
                bundle.collection_scope = self._classify_environment(bundle.domain_type, has_domains=False)
            total_commands = len(self.command_registry)
            for cmd_index, (command, spec) in enumerate(self.command_registry.items(), start=1):
                if cancel_check is not None and cancel_check():
                    raise CollectionError("Check Point collection was cancelled.")
                if progress_callback is not None:
                    progress_callback({"command": command, "index": cmd_index, "total": total_commands})
                if not is_command_supported_for_version(spec, bundle.api_version):
                    scope = self._response_scope(spec, options, bundle=bundle)
                    bundle.collection_completeness[self._operation_key(command, scope)] = CollectionCompletenessRecord(
                        command=command, status=CPStatus.UNSUPPORTED_COMMAND, complete=True,
                        error_message=f"Command {command} is not supported on API version {bundle.api_version}.",
                        **scope,
                    )
                    parts.append(CollectionPart(command, CPStatus.UNSUPPORTED_COMMAND.value, True, 0))
                    continue
                selectors = self._plan_selectors(command, spec, bundle, options)
                if not selectors and self._is_operation_required(command, spec, bundle, options):
                    scope = self._response_scope(spec, options, bundle=bundle)
                    bundle.collection_completeness[self._operation_key(command, scope)] = CollectionCompletenessRecord(
                        command=command, status=CPStatus.NOT_ATTEMPTED, complete=False,
                        error_message="Required operation could not be scheduled because its selector was unavailable.",
                        **scope,
                    )
                    parts.append(CollectionPart(command, CPStatus.NOT_ATTEMPTED.value, False))
                for selector in selectors:
                    if command == "show-access-rulebase" and selector:
                        identity = self._layer_identity(options["domain"] or None, selector[1], bundle)
                        if identity and layer_states.get(identity) in {"in_progress", "complete"}:
                            continue
                    self._collect_command(session, base, command, spec, selector, bundle, parts, options, layer_states)
                if command == "show-domains" and not options["domain"]:
                    domains = _domain_inventory(bundle)
                    if len(domains) > 1:
                        bundle.collection_scope = "mds"
                        options = dict(options, _domain_ambiguous=True)
                    elif len(domains) == 1:
                        resolved_options = dict(options)
                        resolved_options["domain"] = domains[0].get("name") or domains[0].get("uid")
                        self._close(session, base)
                        session, base = self._open(resolved_options)
                        options = resolved_options
                        bundle.selected_domain = resolved_options["domain"]
                        bundle.selected_domain_uid = domains[0].get("uid")
                        bundle.domain_uid = domains[0].get("uid") or bundle.domain_uid
                        bundle.domain_name = domains[0].get("name")
                        bundle.domain_type = self._normalize_domain_type(domains[0].get("domain-type") or domains[0].get("type"))
                        bundle.collection_scope = self._classify_environment(bundle.domain_type, has_domains=True)
                    else:
                        discovery = next((item for item in bundle.responses if item.command == "show-domains"), None)
                        if discovery and (
                            collection_status_is_success(discovery.collection_status)
                            or (discovery.collection_status == CPStatus.UNSUPPORTED_COMMAND and bundle.domain_type != "mds")
                        ):
                            bundle.collection_scope = "standalone"
                        else:
                            options = dict(options, _domain_unknown=True)
                self._sync_selected_uids(bundle, options)
            if not (options.get("_domain_ambiguous") or options.get("_domain_unknown")):
                unresolved_uids = self._resolve_missing_dependencies(session, base, bundle, options, parts)
            else:
                unresolved_uids = []
            if options["gaia_host"]:
                self._collect_gaia(options, bundle, parts)
        finally:
            self._close(session, base)
        stats = _collection_stats(bundle)
        bundle.successful_command_count = stats["successful"]
        bundle.failed_command_count = stats["failed"]
        bundle.unsupported_command_count = stats["unsupported"]
        bundle.permission_denied_count = stats["permission_denied"]
        bundle.coverage_report = self._build_coverage_report(bundle, unresolved_uids)

        status = self._determine_collection_status(bundle, parts, options)
        if status == CollectionStatus.FAILED:
            raise CollectionError("Check Point returned no usable source configuration.")
        safe = sanitize_source_attributes(bundle.model_dump(mode="json", by_alias=True))
        return CollectedSource(self.vendor_id, json.dumps(safe), "live-checkpoint.json",
                               "management-api+ssh" if options["gaia_host"] else self.method, status,
                               {
                                   "domain": options["domain"],
                                   "package": options["package"],
                                   "layer": options["layer"] or None,
                                   "gateway": options["gateway"] or None,
                                   "api_version": bundle.api_version,
                                   "collection_scope": bundle.collection_scope,
                               },
                               tuple(parts),
                               tuple(f"{part.name}: collection incomplete" for part in parts if not part.complete)[:30])

    @staticmethod
    def _plan_selectors(command, spec, bundle, options):
        if command == "show-domains":
            return [] if options["domain"] else [None]
        if spec.scope_type == "GLOBAL" and command != "show-domains":
            selected = CheckPointCollector._inventory_object(bundle, "show-domains", options["domain"])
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
                    if not CheckPointCollector._inventory_object(bundle, "show-packages", selected, domain=options.get("domain")):
                        return []
            if spec.scope_type == "ACCESS_LAYER" and options.get("package"):
                package = CheckPointCollector._inventory_object(bundle, "show-packages", options["package"], domain=options.get("domain"))
                layer = CheckPointCollector._inventory_object(bundle, inventory_command, selected, domain=options.get("domain"))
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
            package = CheckPointCollector._inventory_object(bundle, "show-packages", options["package"], domain=options.get("domain"))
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

    @staticmethod
    def _response_scope(spec, options, selector=None, bundle=None):
        scope = {}
        selected_domain = options["domain"] or None
        domain_obj = CheckPointCollector._inventory_object(bundle, "show-domains", selected_domain)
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
            package = CheckPointCollector._inventory_object(bundle, "show-packages", selected)
            scope.update(package=selected, package_uid=package.get("uid") if package else None,
                         package_name=package.get("name") if package else None)
        elif spec.scope_type == "ACCESS_LAYER":
            selected = (selector[1] if selector else options["layer"]) or None
            layer = CheckPointCollector._inventory_object(bundle, "show-access-layers", selected)
            scope.update(layer=selected, layer_uid=layer.get("uid") if layer else None,
                         layer_name=layer.get("name") if layer else None)
            if options.get("package"):
                package = CheckPointCollector._inventory_object(bundle, "show-packages", options["package"])
                scope.update(package=options["package"], package_uid=package.get("uid") if package else None,
                             package_name=package.get("name") if package else None)
        elif spec.scope_type in {"THREAT_LAYER", "THREAT_EXCEPTION"}:
            selected = selector.get("name") if isinstance(selector, dict) else None
            layer = CheckPointCollector._inventory_object(bundle, "show-threat-layers", selected)
            scope.update(layer=selected, layer_uid=(selector.get("_layer_uid") if isinstance(selector, dict) else None) or (layer.get("uid") if layer else None),
                         layer_name=selected)
            if options.get("package"):
                package = CheckPointCollector._inventory_object(bundle, "show-packages", options["package"])
                scope.update(package=options["package"], package_uid=package.get("uid") if package else None,
                             package_name=package.get("name") if package else None)
            if isinstance(selector, dict):
                scope["parent_rule_uid"] = selector.get("_rule_uid")
        if options.get("gateway"):
            gateway = CheckPointCollector._inventory_object(bundle, "show-gateways-and-servers", options["gateway"])
            scope["gateway"] = options["gateway"]
            if gateway:
                scope["gateway_uid"] = gateway.get("uid")
        return scope

    @staticmethod
    def _inventory_object(bundle, command, identity, domain=None):
        if not bundle or not identity:
            return None
        matches = [
            item for response in bundle.responses if response.command == command
            and (domain is None or response.domain in (None, domain) or response.domain_uid == domain or response.domain_name == domain)
            for item in response.data.get("objects", response.data.get("threat-layers", []))
            if isinstance(item, dict) and identity in {item.get("uid"), item.get("name")}
        ]
        return matches[0] if len(matches) == 1 else None

    @staticmethod
    def _normalize_domain_type(raw_type):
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

    @staticmethod
    def _classify_environment(domain_type, *, has_domains):
        if domain_type == "mds":
            return "mds"
        if domain_type == "global-domain":
            return "global-domain"
        if has_domains or domain_type == "domain":
            return "domain"
        return "standalone"

    @classmethod
    def _sync_selected_uids(cls, bundle, options):
        if options.get("package") and not bundle.selected_package_uid:
            pkg = cls._inventory_object(bundle, "show-packages", options["package"], domain=options.get("domain"))
            if pkg:
                bundle.selected_package_uid = pkg.get("uid")
        if options.get("layer") and not bundle.selected_access_layer_uid:
            layer = cls._inventory_object(bundle, "show-access-layers", options["layer"], domain=options.get("domain"))
            if layer:
                bundle.selected_access_layer_uid = layer.get("uid")
        if options.get("gateway") and not bundle.selected_gateway_uid:
            gw = cls._inventory_object(bundle, "show-gateways-and-servers", options["gateway"], domain=options.get("domain"))
            if gw:
                bundle.gateway_uid = gw.get("uid")
                bundle.selected_gateway_uid = gw.get("uid")

    @classmethod
    def _is_operation_required(cls, command, spec, bundle, options):
        if options.get("_domain_ambiguous") or options.get("_domain_unknown"):
            return spec.required
        if bundle.domain_type == "global-domain":
            if command in {"show-gateways-and-servers", "show-nat-rulebase"}:
                return False
            if command == "show-global-assignments":
                return True
        if options.get("package"):
            pkg = cls._inventory_object(bundle, "show-packages", options["package"], domain=options.get("domain"))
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

    def _determine_collection_status(self, bundle, parts, options):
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
            spec = self.command_registry.get(rec.command)
            is_required = self._is_operation_required(rec.command, spec, bundle, options) if spec else False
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

    @staticmethod
    def _collect_known_uids(bundle):
        known = set()
        for response in bundle.responses:
            data = response.data if isinstance(response.data, dict) else {}
            for key in ("objects", "threat-layers", "objects-dictionary"):
                items = data.get(key)
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict) and item.get("uid"):
                            known.add(str(item["uid"]))
            obj = data.get("object")
            if isinstance(obj, dict) and obj.get("uid"):
                known.add(str(obj["uid"]))
        return known

    @staticmethod
    def _collect_referenced_uids(bundle):
        ref_fields = (
            "source", "destination", "service",
            "original-source", "original-destination", "original-service",
            "translated-source", "translated-destination", "translated-service",
            "protected-scope", "time", "vpn", "install-on",
        )
        referenced = []
        seen = set()
        for response in bundle.responses:
            if response.command not in {"show-access-rulebase", "show-nat-rulebase", "show-threat-rulebase", "show-https-rulebase"}:
                continue
            rulebase = response.data.get("rulebase", []) if isinstance(response.data, dict) else []
            stack = list(rulebase) if isinstance(rulebase, list) else []
            while stack:
                node = stack.pop()
                if not isinstance(node, dict):
                    continue
                if isinstance(node.get("rulebase"), list):
                    stack.extend(node["rulebase"])
                for field in ref_fields:
                    val = node.get(field)
                    items = val if isinstance(val, list) else [val]
                    for item in items:
                        if isinstance(item, dict):
                            uid = item.get("uid")
                        elif isinstance(item, str) and item not in {"Any", "All_Internet", "Original", "None"} and ("-" in item or len(item) >= 8):
                            uid = item
                        else:
                            uid = None
                        if uid and uid not in seen:
                            seen.add(uid)
                            referenced.append(uid)
        return referenced

    def _resolve_missing_dependencies(self, session, base, bundle, options, parts):
        known = self._collect_known_uids(bundle)
        referenced = self._collect_referenced_uids(bundle)
        missing = [uid for uid in referenced if uid not in known]
        if not missing:
            return []
        unresolved = []
        resolved_objects = []
        for uid in missing[:200]:
            try:
                resp = session.post(base + "show-object", json={"uid": uid, "details-level": "full"}, timeout=(15, 60), allow_redirects=False)
                resp.raise_for_status()
                data = resp.json()
                obj = data.get("object") if isinstance(data, dict) else None
                if isinstance(obj, dict) and obj.get("uid"):
                    resolved_objects.append(sanitize_source_attributes(obj))
                    known.add(str(obj["uid"]))
                else:
                    unresolved.append(uid)
            except Exception:
                unresolved.append(uid)
        if resolved_objects:
            from fwmigrate.vendors.checkpoint.models import CheckPointResponse
            bundle.responses.append(CheckPointResponse(
                command="show-object",
                data={"objects": resolved_objects},
                domain=bundle.selected_domain or bundle.domain_name or bundle.domain,
                domain_uid=bundle.selected_domain_uid or bundle.domain_uid,
                domain_name=bundle.domain_name,
                collection_status=CPStatus.SUCCESS_WITH_DATA,
                object_count=len(resolved_objects),
                scope_type="domain",
            ))
            parts.append(CollectionPart("show-object", CPStatus.SUCCESS_WITH_DATA.value, True, len(resolved_objects)))
        return unresolved

    @staticmethod
    def _build_coverage_report(bundle, unresolved_uids):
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

    @staticmethod
    def _supports_api_version(actual, minimum):
        if not actual or not minimum:
            return False
        def parts(value):
            match = re.search(r"\d+(?:\.\d+)*", str(value))
            return tuple(int(piece) for piece in match.group(0).split(".")) if match else ()
        version, required = parts(actual), parts(minimum)
        width = max(len(version), len(required))
        return bool(version and required and version + (0,) * (width - len(version)) >= required + (0,) * (width - len(required)))

    @staticmethod
    def _operation_key(command, scope):
        identity = "|".join(f"{key}={scope[key]}" for key in ("domain_uid", "domain", "package_uid", "package", "layer_uid", "layer", "parent_rule_uid", "gateway_uid", "gateway") if scope.get(key))
        return f"{command}|{identity}" if identity else command

    def _collect_gaia(self, options, bundle, parts):
        gateway = self._inventory_object(bundle, "show-gateways-and-servers", options.get("gateway"))
        if not gateway:
            self._record_gaia_identity_failure(bundle, parts, options, CPStatus.NOT_ATTEMPTED, "Gaia collection requires a uniquely selected management gateway or cluster member.")
            return
        members = gateway.get("members", []) if isinstance(gateway, dict) else []
        raw_members = options.get("gaia_member")
        if isinstance(raw_members, (list, tuple)):
            requested_members = [str(m).strip() for m in raw_members if str(m).strip()]
        elif isinstance(raw_members, str) and "," in raw_members:
            requested_members = [part.strip() for part in raw_members.split(",") if part.strip()]
        elif raw_members:
            requested_members = [str(raw_members).strip()]
        else:
            requested_members = []

        if "cluster" in str(gateway.get("type", "")).casefold() and not requested_members:
            self._record_gaia_identity_failure(bundle, parts, options, CPStatus.NOT_ATTEMPTED, "Select a cluster member before collecting Gaia configuration.")
            return

        if not requested_members:
            targets = [(None, gateway.get("name") or options.get("gateway"), options["gaia_host"])]
        else:
            targets = []
            for member_id in requested_members:
                selected_member = next((item for item in members if isinstance(item, dict)
                                        and member_id in {item.get("uid"), item.get("name")}), None)
                if selected_member is None:
                    member_opts = dict(options, gaia_member=member_id)
                    self._record_gaia_identity_failure(bundle, parts, member_opts, CPStatus.NOT_ATTEMPTED, "Selected Gaia member is not a documented member of the management cluster.")
                    continue
                member_host = (
                    (selected_member.get("ipv4-address") or selected_member.get("ipaddr") or selected_member.get("main-ip-address"))
                    if len(requested_members) > 1
                    else None
                ) or options["gaia_host"]
                targets.append((member_id, selected_member.get("name") or member_id, member_host))

        for member_id, target, ssh_host in targets:
            member_opts = dict(options, gaia_member=member_id, gaia_host=ssh_host)
            self._collect_single_gaia_target(member_opts, gateway, target, bundle, parts)

    def _collect_single_gaia_target(self, options, gateway, target, bundle, parts):
        if not target:
            self._record_gaia_identity_failure(bundle, parts, options, CPStatus.NOT_ATTEMPTED, "Selected management device has no verified hostname identity.")
            return
        connection = None
        try:
            conn_kwargs = {
                "device_type": "checkpoint_gaia",
                "host": options["gaia_host"],
                "port": options["gaia_port"],
                "username": options["gaia_username"],
                "conn_timeout": 15,
                "auth_timeout": 15,
                "banner_timeout": 15,
                "ssh_strict": True,
                "system_host_keys": True,
            }
            if options.get("gaia_key_file"):
                conn_kwargs["use_keys"] = True
                conn_kwargs["key_file"] = options["gaia_key_file"]
            if options.get("gaia_password"):
                conn_kwargs["password"] = options["gaia_password"]
            connection = self.gaia_connection_factory(**conn_kwargs)
        except Exception:
            bundle.gaia_responses.append({
                "command": "gaia/show-configuration",
                "data": {"cli_text": ""},
                "gateway": target,
                "gateway_uid": gateway.get("uid"),
                "cluster_member": options.get("gaia_member"),
                "evidence_class": "config",
                "collection_status": CPStatus.TRANSPORT_ERROR.value,
                "error": "Gaia SSH collection failed.",
            })
            parts.append(CollectionPart("gaia/show-configuration", CPStatus.TRANSPORT_ERROR.value, False))
            return

        try:
            try:
                identity_text = connection.send_command("show hostname", read_timeout=30)
                if len(identity_text.encode("utf-8")) > 100_000:
                    raise CollectionError("Gaia identity output exceeds the size limit.")
                safe_identity = sanitize_raw_text(identity_text)
                actual = _gaia_hostname(safe_identity)
            except Exception:
                self._record_gaia_identity_failure(bundle, parts, options, CPStatus.TRANSPORT_ERROR, "Gaia device identity could not be verified.")
                return
            if not actual or actual.casefold() != target.casefold():
                bundle.gaia_responses.append({
                    "command": "gaia/identity",
                    "data": {"command_output": safe_identity},
                    "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
                    "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
                    "domain_name": bundle.domain_name,
                    "gateway": options.get("gateway"),
                    "gateway_uid": gateway.get("uid"),
                    "cluster_member": options.get("gaia_member"),
                    "scope_type": "gateway",
                    "evidence_class": "operational",
                    "collection_status": CPStatus.API_ERROR.value,
                    "error": "Gaia identity did not match the selected management device.",
                })
                parts.append(CollectionPart("gaia/identity", CPStatus.API_ERROR.value, False))
                return
            options = dict(options, _verified_gaia_gateway=target, _verified_gateway_uid=gateway.get("uid"),
                           _verified_cluster_member=options.get("gaia_member"))
            gaia_version = None
            version_spec = GAIA_COMMAND_REGISTRY.get("gaia/show-version-product")
            if version_spec:
                self._collect_gaia_command(
                    connection, version_spec.source_command, version_spec.cli_command,
                    bundle, parts, options, data_key=version_spec.data_key,
                    evidence_class=version_spec.evidence_class, category=version_spec.category,
                    required=version_spec.required,
                )
                last_ver = bundle.gaia_responses[-1] if bundle.gaia_responses else {}
                gaia_version = (last_ver.get("data") or {}).get(version_spec.data_key) or None
            for spec in GAIA_COMMAND_REGISTRY.values():
                if spec.source_command == "gaia/show-version-product":
                    continue
                if not is_gaia_command_supported(spec, gaia_version):
                    bundle.gaia_responses.append({
                        "command": spec.source_command,
                        "data": {spec.data_key: ""},
                        "gateway": target,
                        "gateway_uid": gateway.get("uid"),
                        "cluster_member": options.get("gaia_member"),
                        "scope_type": "gateway",
                        "evidence_class": spec.evidence_class,
                        "category": spec.category,
                        "collection_status": CPStatus.UNSUPPORTED_COMMAND.value,
                    })
                    parts.append(CollectionPart(spec.source_command, CPStatus.UNSUPPORTED_COMMAND.value, True, 0))
                    continue
                self._collect_gaia_command(
                    connection, spec.source_command, spec.cli_command,
                    bundle, parts, options, data_key=spec.data_key,
                    evidence_class=spec.evidence_class, category=spec.category,
                    required=spec.required,
                )
        finally:
            connection.disconnect()

    @staticmethod
    def _record_gaia_identity_failure(bundle, parts, options, status, message):
        bundle.gaia_responses.append({
            "command": "gaia/identity", "data": {"command_output": ""},
            "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
            "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
            "domain_name": bundle.domain_name,
            "gateway": options.get("gateway"), "cluster_member": options.get("gaia_member"),
            "scope_type": "gateway", "collection_status": status.value, "error": message,
        })
        parts.append(CollectionPart("gaia/identity", status.value, False))

    @staticmethod
    def _collect_gaia_command(
        connection, source_command, cli_command, bundle, parts, options, *, data_key,
        evidence_class="operational", category="system", required=False,
    ):
        try:
            content = connection.send_command(cli_command, read_timeout=60)
            if len(content.encode("utf-8")) > 25_000_000:
                raise CollectionError("Gaia command output exceeds the size limit.")
            safe_content = sanitize_raw_text(content)
            failure_status = _classify_gaia_output(safe_content)
            if failure_status is not None:
                bundle.gaia_responses.append({
                    "command": source_command,
                    "data": {data_key: ""},
                    "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
                    "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
                    "domain_name": bundle.domain_name,
                    "gateway": options.get("_verified_gaia_gateway"),
                    "gateway_uid": options.get("_verified_gateway_uid"),
                    "cluster_member": options.get("_verified_cluster_member"),
                    "scope_type": "gateway",
                    "evidence_class": evidence_class,
                    "category": category,
                    "parser_consumer": "gaia-config" if data_key == "cli_text" else "source-inventory",
                    "expected_response_shape": data_key,
                    "collection_status": failure_status.value,
                    "source_response": safe_content[:2000],
                    "error": "Gaia command returned an error response.",
                })
                parts.append(CollectionPart(source_command, failure_status.value, False))
                return
            if required and not safe_content.strip():
                bundle.gaia_responses.append({
                    "command": source_command,
                    "data": {data_key: ""},
                    "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
                    "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
                    "domain_name": bundle.domain_name,
                    "gateway": options.get("_verified_gaia_gateway"),
                    "gateway_uid": options.get("_verified_gateway_uid"),
                    "cluster_member": options.get("_verified_cluster_member"),
                    "scope_type": "gateway",
                    "evidence_class": evidence_class,
                    "category": category,
                    "parser_consumer": "gaia-config" if data_key == "cli_text" else "source-inventory",
                    "expected_response_shape": data_key,
                    "collection_status": CPStatus.API_ERROR.value,
                    "error": "Required Gaia command returned empty output.",
                })
                parts.append(CollectionPart(source_command, CPStatus.API_ERROR.value, False))
                return
            status = CPStatus.SUCCESS_WITH_DATA if safe_content.strip() else CPStatus.SUCCESS_EMPTY
            bundle.gaia_responses.append({
                "command": source_command,
                "data": {data_key: safe_content},
                "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
                "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
                "domain_name": bundle.domain_name,
                "gateway": options.get("_verified_gaia_gateway"),
                "gateway_uid": options.get("_verified_gateway_uid"),
                "cluster_member": options.get("_verified_cluster_member"),
                "scope_type": "gateway",
                "evidence_class": evidence_class,
                "category": category,
                "parser_consumer": "gaia-config" if data_key == "cli_text" else "source-inventory",
                "expected_response_shape": data_key,
                "collection_status": status.value,
                "object_count": 1 if safe_content.strip() else 0,
            })
            parts.append(CollectionPart(
                source_command, status.value, True, 1 if safe_content.strip() else 0,
            ))
            return
        except Exception:
            bundle.gaia_responses.append({
                "command": source_command,
                "data": {data_key: ""},
                "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
                "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
                "domain_name": bundle.domain_name,
                "gateway": options.get("_verified_gaia_gateway"),
                "gateway_uid": options.get("_verified_gateway_uid"),
                "cluster_member": options.get("_verified_cluster_member"),
                "scope_type": "gateway",
                "evidence_class": evidence_class,
                "category": category,
                "parser_consumer": "gaia-config" if data_key == "cli_text" else "source-inventory",
                "expected_response_shape": data_key,
                "collection_status": CPStatus.TRANSPORT_ERROR.value,
                "error": "Gaia command collection failed.",
            })
            parts.append(CollectionPart(source_command, CPStatus.TRANSPORT_ERROR.value, False))
            return

    def _collect_command(self, session, base, command, spec, selector, bundle, parts, options, layer_states,
                         parent_layer_uid=None, parent_rule_uid=None, seen_inline=None):
        from .pagination import _collect_command
        return _collect_command(
            self, session, base, command, spec, selector, bundle, parts, options, layer_states,
            parent_layer_uid=parent_layer_uid, parent_rule_uid=parent_rule_uid, seen_inline=seen_inline,
        )

    @staticmethod
    def _inline_references(rulebase):
        from .pagination import _inline_references
        return _inline_references(rulebase)

    @staticmethod
    def _inline_layer(reference, bundle, domain=None):
        from .pagination import _inline_layer
        return _inline_layer(reference, bundle, domain)

    @staticmethod
    def _layer_identity(domain, layer, bundle):
        from .pagination import _layer_identity
        return _layer_identity(domain, layer, bundle)

    def _record_unresolved_inline(self, command, spec, reference, parent, scope, bundle, parts):
        from .pagination import _record_unresolved_inline
        return _record_unresolved_inline(self, command, spec, reference, parent, scope, bundle, parts)
