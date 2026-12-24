"""Check Point Management API and optional Gaia SSH collection."""

import json
import re
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version

from fwmigrate.extraction.sanitize import sanitize_raw_text, sanitize_source_attributes
from fwmigrate.vendors.checkpoint.models import (
    CheckPointExportBundle, CheckPointResponse, CollectionCompletenessRecord,
    CollectionStatus as CPStatus, collection_status_is_success,
)
from fwmigrate.vendors.checkpoint.r81_commands import R81_COMMAND_REGISTRY
from fwmigrate.vendors.checkpoint.loader import validate_pagination

from .contracts import CollectedSource, CollectionError, CollectionPart, CollectionStatus, validate_connection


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
    )

    def __init__(self, api_session_factory=None, gaia_connection_factory=None, command_registry=None):
        self.api_session_factory = _default_api_session_factory if api_session_factory is None else api_session_factory
        self.gaia_connection_factory = _default_gaia_connection_factory if gaia_connection_factory is None else gaia_connection_factory
        self.command_registry = R81_COMMAND_REGISTRY if command_registry is None else command_registry

    def validate_options(self, connection):
        options = validate_connection(connection, port=443, optional=("domain", "package", "layer", "gateway", "gaia_member", "gaia_host", "gaia_username", "gaia_password"))
        options["verify_tls"] = connection.get("verify_tls", True)
        if not isinstance(options["verify_tls"], bool):
            raise ValueError("verify_tls must be a boolean.")
        if not options["verify_tls"]:
            raise ValueError("TLS certificate verification cannot be disabled.")
        try:
            options["gaia_port"] = int(connection.get("gaia_port", 22))
        except (TypeError, ValueError) as exc:
            raise ValueError("Gaia SSH port must be between 1 and 65535.") from exc
        if options["gaia_host"] and (not options["gaia_username"] or not options["gaia_password"] or not 1 <= options["gaia_port"] <= 65535):
            raise ValueError("Gaia SSH host, username, password, and valid port are required together.")
        if any(character in options["gaia_host"] for character in "/@?#\\"):
            raise ValueError("Gaia SSH host must be a hostname or IP address.")
        return options

    def _open(self, options):
        session = self.api_session_factory()
        session.verify = True
        base = f'https://{options["host"]}:{options["port"]}/web_api/'
        payload = {"user": options["username"], "password": options["password"]}
        if options["domain"]:
            payload["domain"] = options["domain"]
        try:
            response = session.post(base + "login", json=payload, timeout=(15, 60), allow_redirects=False)
            response.raise_for_status()
            login_data = response.json()
            sid = login_data.get("sid")
            if not sid:
                raise CollectionError("Check Point login did not return a session ID.")
            session.headers["X-chkp-sid"] = sid
            session._fwmigrate_api_version = login_data.get("api-server-version")
            domain = login_data.get("domain") if isinstance(login_data.get("domain"), dict) else {}
            session._fwmigrate_domain = sanitize_source_attributes(domain)
            return session, base
        except Exception as exc:
            session.close()
            raise CollectionError("Check Point authentication failed.") from exc

    @staticmethod
    def _close(session, base):
        try:
            session.post(base + "logout", json={}, timeout=(15, 30), allow_redirects=False)
        except Exception:
            pass
        finally:
            session.close()

    def test_connection(self, options):
        session, base = self._open(options)
        self._close(session, base)

    def collect(self, options):
        session, base = self._open(options)
        bundle = CheckPointExportBundle(selected_domain=options["domain"] or None,
                                       selected_package=options["package"] or None,
                                       selected_access_layer=options["layer"] or None,
                                       selected_gateway=options["gateway"] or None,
                                       management_server=options["host"],
                                       api_version=getattr(session, "_fwmigrate_api_version", None),
                                       collector_version=_collector_version(),
                                       collection_timestamp=datetime.now(timezone.utc).isoformat(),
                                       requested_scope={key: options[key] or None for key in ("domain", "package", "layer", "gateway")})
        parts = []
        layer_states = {}
        try:
            login_domain = getattr(session, "_fwmigrate_domain", {})
            bundle.domain_uid = login_domain.get("uid")
            bundle.domain_name = login_domain.get("name")
            bundle.domain_type = login_domain.get("type")
            bundle.selected_domain_uid = bundle.domain_uid if options["domain"] else None
            for command, spec in self.command_registry.items():
                selectors = self._plan_selectors(command, spec, bundle, options)
                if not selectors and spec.required:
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
                        options = dict(options, _domain_ambiguous=True)
                    if len(domains) == 1:
                        resolved_options = dict(options)
                        resolved_options["domain"] = domains[0].get("name") or domains[0].get("uid")
                        self._close(session, base)
                        session, base = self._open(resolved_options)
                        options = resolved_options
                        bundle.selected_domain = resolved_options["domain"]
                        bundle.selected_domain_uid = domains[0].get("uid")
                        bundle.domain_name = domains[0].get("name")
                        bundle.domain_type = domains[0].get("type")
                    elif not domains:
                        discovery = next((item for item in bundle.responses if item.command == "show-domains"), None)
                        if discovery and collection_status_is_success(discovery.collection_status):
                            bundle.collection_scope = "standalone"
                        else:
                            options = dict(options, _domain_unknown=True)
            if options["gaia_host"]:
                self._collect_gaia(options, bundle, parts)
        finally:
            self._close(session, base)
        stats = _collection_stats(bundle)
        bundle.successful_command_count = stats["successful"]
        bundle.failed_command_count = stats["failed"]
        bundle.unsupported_command_count = stats["unsupported"]
        bundle.permission_denied_count = stats["permission_denied"]

        usable = any(part.count for part in parts)
        failed = any(not part.complete and self.command_registry.get(part.name, None) and self.command_registry[part.name].required for part in parts)
        failed = failed or any(part.status in (
            CPStatus.API_ERROR.value,
            CPStatus.PERMISSION_DENIED.value,
            CPStatus.TRANSPORT_ERROR.value,
            CPStatus.UNSUPPORTED_COMMAND.value,
        ) for part in parts)
        status = CollectionStatus.PARTIAL if failed and usable else CollectionStatus.FAILED if failed else CollectionStatus.SUCCESS
        if status == CollectionStatus.FAILED:
            raise CollectionError("Check Point returned no usable source configuration.")
        safe = sanitize_source_attributes(bundle.model_dump(mode="json", by_alias=True))
        return CollectedSource(self.vendor_id, json.dumps(safe), "live-checkpoint.json",
                               "management-api+ssh" if options["gaia_host"] else self.method, status,
                               {"domain": options["domain"], "package": options["package"]}, tuple(parts),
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
        if spec.scope_type == "PACKAGE":
            selected = options["package"]
            inventory_command, selector_key = "show-packages", "package"
        elif spec.scope_type == "ACCESS_LAYER":
            selected = options["layer"]
            inventory_command, selector_key = "show-access-layers", "name"
        else:
            return [None]
        if selected:
            if spec.scope_type == "ACCESS_LAYER" and options.get("package"):
                package = CheckPointCollector._inventory_object(bundle, "show-packages", options["package"])
                layer = CheckPointCollector._inventory_object(bundle, inventory_command, selected)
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
            package = next((item for response in bundle.responses if response.command == "show-packages"
                            for item in response.data.get("objects", [])
                            if isinstance(item, dict) and item.get("name") == options["package"]
                            and (not options["domain"] or response.domain == options["domain"])), None)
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

    def _collect_command(self, session, base, command, spec, selector, bundle, parts, options, layer_states,
                         parent_layer_uid=None, parent_rule_uid=None, seen_inline=None):
        offset = 0
        scope = self._response_scope(spec, options, selector, bundle)
        operation_key = self._operation_key(command, scope)
        page_records = []
        inline_entries = []
        seen_inline = set() if seen_inline is None else seen_inline
        if command == "show-access-rulebase" and selector:
            identity = self._layer_identity(scope.get("domain"), selector[1], bundle)
            if identity:
                layer_states[identity] = "in_progress"
        for page in range(100):
            payload = {"limit": spec.page_limit, "offset": offset} if spec.pagination_required else {}
            if spec.details_level_full:
                payload["details-level"] = "full"
            if spec.use_object_dictionary and self._supports_api_version(
                getattr(session, "_fwmigrate_api_version", None), spec.minimum_api_version
            ):
                payload["use-object-dictionary"] = True
            if isinstance(selector, dict):
                payload.update({key: value for key, value in selector.items() if not key.startswith("_")})
            elif selector:
                payload[selector[0]] = selector[1]
            try:
                response = session.post(base + command, json=payload, timeout=(15, 60), allow_redirects=False)
                response.raise_for_status()
                if len(response.content) > 10_000_000:
                    raise CollectionError("Check Point response exceeds the size limit.")
                data = response.json()
                if not isinstance(data, dict) or spec.expected_response_shape not in data:
                    raise CollectionError("Check Point returned an unexpected response shape.")
                items = data[spec.expected_response_shape]
                if not isinstance(items, list):
                    raise CollectionError("Check Point returned an unexpected item list.")
                if spec.pagination_required and any(data.get(key) is None for key in ("from", "to", "total")):
                    raise CollectionError("Check Point paginated response is missing native pagination metadata.")
                status = CPStatus.SUCCESS_WITH_DATA if items else CPStatus.SUCCESS_EMPTY
                response_scope = {key: value for key, value in scope.items() if key != "parent_rule_uid"}
                record = CheckPointResponse(command=command, data=sanitize_source_attributes(data), **response_scope,
                                            scope_type=spec.scope_type.lower(),
                                            parent_layer_uid=parent_layer_uid,
                                            parent_rule_uid=scope.get("parent_rule_uid") or parent_rule_uid,
                                            collection_status=status, object_count=len(items),
                                            from_index=data.get("from"), to_index=data.get("to"), total=data.get("total"),
                                            expected_response_shape=spec.expected_response_shape)
                bundle.responses.append(record)
                page_records.append(record)
                inline_entries.extend(items)
                parts.append(CollectionPart(command, status.value, True, len(items)))
                to_index = data.get("to")
                if spec.pagination_required:
                    valid, _ = validate_pagination(page_records, require_complete=False)
                    if not valid:
                        raise CollectionError("Check Point pagination metadata is inconsistent.")
                if not spec.pagination_required or to_index >= data["total"]:
                    valid, _ = validate_pagination(page_records)
                    if not valid:
                        bundle.collection_completeness[operation_key].complete = False
                        bundle.collection_completeness[operation_key].status = CPStatus.API_ERROR
                        bundle.collection_completeness[operation_key].error_message = "Pagination metadata is inconsistent."
                        parts.append(CollectionPart(command, CPStatus.API_ERROR.value, False))
                        if command == "show-access-rulebase" and selector and identity:
                            layer_states[identity] = "failed"
                    elif command == "show-access-rulebase":
                        if identity:
                            layer_states[identity] = "complete"
                        bundle.collection_completeness[operation_key] = CollectionCompletenessRecord(
                            command=command, status=status, complete=True,
                            object_count=sum(page.object_count or 0 for page in page_records), **scope,
                        )
                        root_uid = next((item.data.get("uid") for item in page_records if item.data.get("uid")), None)
                        for rule in self._inline_references(inline_entries):
                            reference = rule.get("inline-layer")
                            child = self._inline_layer(reference, bundle, scope.get("domain"))
                            parent = (root_uid, rule.get("uid"))
                            if child is None:
                                self._record_unresolved_inline(command, spec, reference, parent, scope, bundle, parts)
                                continue
                            child_uid, child_name = child
                            child_identity = self._layer_identity(scope.get("domain"), child_uid or child_name, bundle)
                            encoded_parent = f"inline-parent:{root_uid or ''}:{rule.get('uid') or ''}"
                            for item in bundle.responses:
                                if item.command == command and item.layer == child_name and encoded_parent not in item.collection_warnings:
                                    item.collection_warnings.append(encoded_parent)
                            if child_identity:
                                state = layer_states.get(child_identity)
                                if state in {"in_progress", "complete"}:
                                    continue
                                layer_states[child_identity] = "in_progress"
                            if not child_name:
                                self._record_unresolved_inline(command, spec, reference, parent, scope, bundle, parts)
                                continue
                            before = len(bundle.responses)
                            self._collect_command(session, base, command, spec, ("name", child_name), bundle, parts, options, layer_states,
                                                  parent_layer_uid=root_uid, parent_rule_uid=rule.get("uid"), seen_inline=seen_inline)
                            if child_identity:
                                child_records = [item for item in bundle.responses[before:] if item.command == command]
                                layer_states[child_identity] = "complete" if child_records and all(
                                    collection_status_is_success(item.collection_status) for item in child_records
                                ) else "failed"
                            # The original response keeps the first parent; every parent edge is
                            # retained in collection_warnings without duplicate pagination pages.
                            if child_identity:
                                encoded_parent = f"inline-parent:{root_uid or ''}:{rule.get('uid') or ''}"
                                for item in bundle.responses:
                                    if item.command == command and item.layer == child_name and encoded_parent not in item.collection_warnings:
                                        item.collection_warnings.append(encoded_parent)
                            # Response pages remain unique by layer for pagination grouping.
                            # Keep every shared-layer parent edge in the existing evidence field.
                    else:
                        bundle.collection_completeness[operation_key] = CollectionCompletenessRecord(
                            command=command, status=status, complete=True,
                            object_count=sum(page.object_count or 0 for page in page_records), **scope,
                        )
                    return
                if not items:
                    raise CollectionError("Check Point pagination stopped early.")
                offset = to_index
            except Exception as exc:
                status = _classify_management_error(exc)
                error_code = _management_error_code(exc)
                bundle.responses.append(CheckPointResponse(
                    command=command, data={}, collection_status=status,
                    collection_error_code=error_code,
                    error="Collection request failed.", **scope,
                ))
                parts.append(CollectionPart(command, status.value, False))
                bundle.collection_completeness[operation_key] = CollectionCompletenessRecord(
                    command=command, status=status, complete=False,
                    error_code=error_code, error_message="Collection request failed.", **scope,
                )
                if command == "show-access-rulebase" and selector:
                    identity = self._layer_identity(scope.get("domain"), selector[1], bundle)
                    if identity:
                        layer_states[identity] = "failed"
                return
        parts.append(CollectionPart(command, CPStatus.API_ERROR.value, False))
        bundle.collection_completeness[operation_key] = CollectionCompletenessRecord(command=command, status=CPStatus.API_ERROR, complete=False, error_message="Pagination page limit exceeded.", **scope)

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
    def _inventory_object(bundle, command, identity):
        if not bundle or not identity:
            return None
        matches = [
            item for response in bundle.responses if response.command == command
            for item in response.data.get("objects", response.data.get("threat-layers", []))
            if isinstance(item, dict) and identity in {item.get("uid"), item.get("name")}
        ]
        return matches[0] if len(matches) == 1 else None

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

    @staticmethod
    def _inline_references(rulebase):
        result = []
        def walk(value):
            if isinstance(value, dict):
                if str(value.get("type", "")).lower() == "access-rule" and value.get("inline-layer"):
                    result.append(value)
                for child in value.values():
                    if isinstance(child, (dict, list)): walk(child)
            elif isinstance(value, list):
                for child in value: walk(child)
        walk(rulebase)
        return result


    @staticmethod
    def _inline_layer(reference, bundle, domain=None):
        if isinstance(reference, dict):
            if reference.get("name"):
                return str(reference.get("uid") or ""), str(reference["name"])
            uid = reference.get("uid")
        else:
            uid = reference if reference else None
        key = uid
        if not key:
            return None
        matches = []
        for response in bundle.responses:
            if response.command == "show-access-layers":
                for layer in response.data.get("objects", []):
                    if (isinstance(layer, dict) and (layer.get("uid") == key or layer.get("name") == key)
                            and (domain is None or response.domain in (None, domain))):
                        matches.append((str(layer.get("uid") or ""), str(layer.get("name") or "") or None))
        unique = list(dict.fromkeys(matches))
        return unique[0] if len(unique) == 1 else None

    @staticmethod
    def _layer_identity(domain, reference, bundle):
        resolved = CheckPointCollector._inline_layer(reference, bundle, domain)
        if resolved and resolved[0]:
            return (domain or "global", "uid", resolved[0])
        if isinstance(reference, dict):
            uid, name = reference.get("uid"), reference.get("name")
        else:
            uid, name = None, reference
        value = uid or name or reference
        return (domain or "global", "name", str(value).casefold()) if value else None

    def _record_unresolved_inline(self, command, spec, reference, parent, scope, bundle, parts):
        label = reference.get("uid") if isinstance(reference, dict) else reference
        operation_scope = dict(scope)
        operation_scope["layer"] = f"unresolved-inline:{label or 'unknown'}"
        key = self._operation_key(command, operation_scope)
        message = "Inline access layer could not be resolved from the scoped access-layer inventory."
        bundle.collection_completeness[key] = CollectionCompletenessRecord(
            command=command, status=CPStatus.NOT_ATTEMPTED, complete=False,
            error_message=message, **operation_scope,
        )
        parts.append(CollectionPart(command, CPStatus.NOT_ATTEMPTED.value, False))

    def _collect_gaia(self, options, bundle, parts):
        gateway = self._inventory_object(bundle, "show-gateways-and-servers", options.get("gateway"))
        if not gateway:
            self._record_gaia_identity_failure(bundle, parts, options, CPStatus.NOT_ATTEMPTED, "Gaia collection requires a uniquely selected management gateway or cluster member.")
            return
        members = gateway.get("members", []) if isinstance(gateway, dict) else []
        selected_member = next((item for item in members if isinstance(item, dict)
                                and options.get("gaia_member") in {item.get("uid"), item.get("name")}), None)
        if options.get("gaia_member") and selected_member is None:
            self._record_gaia_identity_failure(bundle, parts, options, CPStatus.NOT_ATTEMPTED, "Selected Gaia member is not a documented member of the management cluster.")
            return
        if "cluster" in str(gateway.get("type", "")).casefold() and not options.get("gaia_member"):
            self._record_gaia_identity_failure(bundle, parts, options, CPStatus.NOT_ATTEMPTED, "Select a cluster member before collecting Gaia configuration.")
            return
        target = (selected_member.get("name") if selected_member else None) or gateway.get("name") or options.get("gateway")
        if not target:
            self._record_gaia_identity_failure(bundle, parts, options, CPStatus.NOT_ATTEMPTED, "Selected management device has no verified hostname identity.")
            return
        connection = None
        try:
            connection = self.gaia_connection_factory(
                device_type="checkpoint_gaia",
                host=options["gaia_host"],
                port=options["gaia_port"],
                username=options["gaia_username"],
                password=options["gaia_password"],
                conn_timeout=15,
                auth_timeout=15,
                banner_timeout=15,
                ssh_strict=True,
                system_host_keys=True,
            )
        except Exception:
            bundle.gaia_responses.append({
                "command": "gaia/show-configuration",
                "data": {"cli_text": ""},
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
                    "collection_status": CPStatus.API_ERROR.value,
                    "error": "Gaia identity did not match the selected management device.",
                })
                parts.append(CollectionPart("gaia/identity", CPStatus.API_ERROR.value, False))
                return
            options = dict(options, _verified_gaia_gateway=target, _verified_gateway_uid=gateway.get("uid"),
                           _verified_cluster_member=options.get("gaia_member"))
            self._collect_gaia_command(
                connection, "gaia/show-configuration", "show configuration",
                bundle, parts, options, data_key="cli_text",
            )
            for source_command, cli_command in _GAIA_EVIDENCE_COMMANDS:
                self._collect_gaia_command(
                    connection, source_command, cli_command,
                    bundle, parts, options, data_key="command_output",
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
                    "parser_consumer": "gaia-config" if data_key == "cli_text" else "source-inventory",
                    "expected_response_shape": data_key,
                    "collection_status": failure_status.value,
                    "source_response": safe_content[:2000],
                    "error": "Gaia command returned an error response.",
                })
                parts.append(CollectionPart(source_command, failure_status.value, False))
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
                "parser_consumer": "gaia-config" if data_key == "cli_text" else "source-inventory",
                "expected_response_shape": data_key,
                "collection_status": CPStatus.TRANSPORT_ERROR.value,
                "error": "Gaia command collection failed.",
            })
            parts.append(CollectionPart(source_command, CPStatus.TRANSPORT_ERROR.value, False))
            return


def _classify_gaia_output(content):
    if not content:
        return None
    if re.search(r"(?im)^\s*(?:permission denied|not authorized|authorization failed)\b", content):
        return CPStatus.PERMISSION_DENIED
    if re.search(
        r"(?im)^\s*(?:unknown command|invalid command|command not found|unsupported command|"
        r"command is not supported)\b",
        content,
    ):
        return CPStatus.UNSUPPORTED_COMMAND
    if re.search(r"(?im)^\s*(?:CLINFR\d+|ERROR\s*:|ERROR\s+-)", content):
        return CPStatus.API_ERROR
    return None


def _default_api_session_factory():
    try:
        import requests
    except ImportError as exc:
        raise CollectionError("Live collection requires the collection extra (requests).") from exc
    return requests.Session()


def _default_gaia_connection_factory(**kwargs):
    try:
        from netmiko import ConnectHandler
    except ImportError as exc:
        raise CollectionError("Live Gaia collection requires the collection extra (netmiko).") from exc
    return ConnectHandler(**kwargs)


def _collector_version():
    try:
        return version("firewall-migration-tool")
    except PackageNotFoundError:
        return None


def _gaia_hostname(content):
    lines = [line.strip() for line in str(content).splitlines() if line.strip()]
    if len(lines) == 1:
        return lines[0].split(":", 1)[1].strip() if lines[0].lower().startswith("hostname:") else lines[0]
    return None


def _collection_stats(bundle):
    management = tuple(bundle.collection_completeness.values())
    gaia = tuple(bundle.gaia_responses)
    statuses = [item.status for item in management]
    statuses.extend(item.get("collection_status") for item in gaia)
    normalized = []
    for status in statuses:
        try:
            normalized.append(CPStatus(status))
        except (TypeError, ValueError):
            continue
    return {
        "successful": sum(collection_status_is_success(status) for status in normalized),
        "failed": sum(status in {
            CPStatus.API_ERROR, CPStatus.TRANSPORT_ERROR, CPStatus.ERROR, CPStatus.NOT_ATTEMPTED,
        } for status in normalized),
        "unsupported": sum(status == CPStatus.UNSUPPORTED_COMMAND for status in normalized),
        "permission_denied": sum(status == CPStatus.PERMISSION_DENIED for status in normalized),
    }


def _discovered_domains(bundle):
    return tuple(item.get("name") or item.get("uid") for item in _domain_inventory(bundle)
                 if item.get("name") or item.get("uid"))


def _domain_inventory(bundle):
    result = []
    for response in bundle.responses:
        if response.command != "show-domains":
            continue
        for item in response.data.get("objects", []):
            if not isinstance(item, dict):
                continue
            identity = item.get("uid") or item.get("name")
            if identity and all((entry.get("uid") or entry.get("name")) != identity for entry in result):
                result.append(item)
    return tuple(result)


def _management_error_payload(error):
    response = getattr(error, "response", None)
    if response is None:
        return {}
    try:
        payload = response.json()
    except Exception:
        return {}
    return payload if isinstance(payload, dict) else {}


def _management_error_code(error):
    payload = _management_error_payload(error)
    value = payload.get("code")
    return sanitize_raw_text(str(value)) if value is not None else None


def _classify_management_error(error):
    response = getattr(error, "response", None)
    code = getattr(response, "status_code", None)
    if code == 403:
        return CPStatus.PERMISSION_DENIED

    payload = _management_error_payload(error)
    capability_evidence = " ".join(
        str(payload.get(key) or "") for key in ("code", "message")
    ).lower().replace("-", "_").replace(" ", "_")
    if any(token in capability_evidence for token in (
        "command_not_found", "unknown_command", "unsupported_command",
        "command_is_not_supported", "not_supported",
    )):
        return CPStatus.UNSUPPORTED_COMMAND

    if code is not None or isinstance(error, (CollectionError, ValueError, TypeError)):
        return CPStatus.API_ERROR
    return CPStatus.TRANSPORT_ERROR
