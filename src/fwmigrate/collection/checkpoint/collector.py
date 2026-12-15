"""Check Point Management API and optional Gaia SSH collector."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes
from fwmigrate.vendors.checkpoint.models import (
    CheckPointExportBundle,
    CollectionCompletenessRecord,
    CollectionStatus as CPStatus,
    collection_status_is_success,
)
from fwmigrate.vendors.checkpoint.r81_commands import (
    R81_COMMAND_REGISTRY,
    infer_release_from_api_version,
    is_command_supported_for_version,
)

from ..contracts import CollectedSource, CollectionError, CollectionPart, CollectionStatus
from .acquisition import (
    collect_gaia,
    collect_gaia_command,
    collect_known_uids,
    collect_referenced_uids,
    collect_single_gaia_target,
    record_gaia_identity_failure,
    resolve_missing_dependencies,
)
from .authentication import close_session, open_session, validate_options
from .client import _default_api_session_factory, _default_gaia_connection_factory
from .planning import (
    build_coverage_report,
    classify_environment,
    determine_collection_status,
    inventory_object,
    is_operation_required,
    normalize_domain_type,
    operation_key,
    plan_selectors,
    response_scope,
    supports_api_version,
    sync_selected_uids,
)
from .snapshot import _collection_stats, _collector_version, _domain_inventory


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
        bundle = CheckPointExportBundle(
            selected_domain=options["domain"] or None,
            selected_package=options["package"] or None,
            selected_access_layer=options["layer"] or None,
            selected_gateway=options["gateway"] or None,
            management_server=options["host"],
            api_version=getattr(session, "_fwmigrate_api_version", None),
            management_release=infer_release_from_api_version(getattr(session, "_fwmigrate_api_version", None)),
            collector_version=_collector_version(),
            collection_timestamp=datetime.now(timezone.utc).isoformat(),
            requested_scope={key: options[key] or None for key in ("domain", "package", "layer", "gateway")},
        )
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
        return CollectedSource(
            self.vendor_id, json.dumps(safe), "live-checkpoint.json",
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
            tuple(f"{part.name}: collection incomplete" for part in parts if not part.complete)[:30],
        )

    @staticmethod
    def _plan_selectors(command, spec, bundle, options):
        return plan_selectors(command, spec, bundle, options)

    @staticmethod
    def _response_scope(spec, options, selector=None, bundle=None):
        return response_scope(spec, options, selector=selector, bundle=bundle)

    @staticmethod
    def _inventory_object(bundle, command, identity, domain=None):
        return inventory_object(bundle, command, identity, domain=domain)

    @staticmethod
    def _normalize_domain_type(raw_type):
        return normalize_domain_type(raw_type)

    @staticmethod
    def _classify_environment(domain_type, *, has_domains):
        return classify_environment(domain_type, has_domains=has_domains)

    @classmethod
    def _sync_selected_uids(cls, bundle, options):
        return sync_selected_uids(bundle, options)

    @classmethod
    def _is_operation_required(cls, command, spec, bundle, options):
        return is_operation_required(command, spec, bundle, options)

    def _determine_collection_status(self, bundle, parts, options):
        return determine_collection_status(self, bundle, parts, options)

    @staticmethod
    def _collect_known_uids(bundle):
        return collect_known_uids(bundle)

    @staticmethod
    def _collect_referenced_uids(bundle):
        return collect_referenced_uids(bundle)

    def _resolve_missing_dependencies(self, session, base, bundle, options, parts):
        return resolve_missing_dependencies(session, base, bundle, options, parts)

    @staticmethod
    def _build_coverage_report(bundle, unresolved_uids):
        return build_coverage_report(bundle, unresolved_uids)

    @staticmethod
    def _supports_api_version(actual, minimum):
        return supports_api_version(actual, minimum)

    @staticmethod
    def _operation_key(command, scope):
        return operation_key(command, scope)

    def _collect_gaia(self, options, bundle, parts):
        return collect_gaia(self, options, bundle, parts)

    def _collect_single_gaia_target(self, options, gateway, target, bundle, parts):
        return collect_single_gaia_target(self, options, gateway, target, bundle, parts)

    @staticmethod
    def _record_gaia_identity_failure(bundle, parts, options, status, message):
        return record_gaia_identity_failure(bundle, parts, options, status, message)

    @staticmethod
    def _collect_gaia_command(
        connection, source_command, cli_command, bundle, parts, options, *, data_key,
        evidence_class="operational", category="system", required=False,
    ):
        return collect_gaia_command(
            connection, source_command, cli_command, bundle, parts, options,
            data_key=data_key, evidence_class=evidence_class, category=category, required=required,
        )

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
