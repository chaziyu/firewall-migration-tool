"""PAN-OS Excel row builders (shared)."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator
import xml.etree.ElementTree as ET

from ...sanitization import sanitize_panos_attributes
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
from ...source_report import PaloAltoSourceResult
from ...extraction.registry import registered_typed_collections
from ...identity import source_identity, source_identity_text
from ...relationships.associations import InterfaceManagementAccess
from fwmigrate.source_reporting.identity import identity_projection
from fwmigrate.source_reporting.cell_values import has_reported_value


def _scope_id(scope: PANSourceScope | None) -> str:
    return pan_scope_identity(scope) if scope else "<unscoped>"

def _scope(scope: PANSourceScope | None) -> tuple[str | None, str | None]:
    return (scope.kind, scope.name) if scope else (None, None)

def _text(value: Any) -> Any:
    if isinstance(value, dict):
        return "; ".join(f"{key}: {_text(item)}" for key, item in value.items()) if has_reported_value(value) else ""
    if isinstance(value, (list, tuple, set)) or (hasattr(value, "__iter__") and not isinstance(value, (str, bytes))):
        return ", ".join(str(item) for item in value) if not isinstance(value, (list, tuple)) or has_reported_value(value) else ""
    return value

def _additional_settings(*settings: dict[str, Any]) -> str:
    return "; ".join(text for value in settings if value
                     if (text := _text(sanitize_panos_attributes(value))))

@dataclass(slots=True)
class _PANExcelContext:
    analysis: PaloAltoSourceResult
    source_name: str | None = None
    collection_status: str | None = None
    validation_by_object: dict[tuple, tuple[Any, ...]] = field(init=False)
    validation_legacy: dict[tuple, tuple[Any, ...]] = field(init=False)
    legacy_owner_counts: Counter = field(init=False)
    legacy_name_counts: Counter = field(init=False)
    references_by_owner: dict[tuple, tuple[Any, ...]] = field(init=False)
    validation_by_scope: dict[str, tuple[Any, ...]] = field(init=False)
    typed_paths: set[str] = field(init=False)
    source_domains: Counter = field(init=False)
    extracted_domains: Counter = field(init=False)
    domain_statuses: dict[str, tuple[str, ...]] = field(init=False)
    _engineer_audit: dict[str, Any] | None = field(init=False, default=None)
    management_access: InterfaceManagementAccess = field(init=False)
    _identity_fields: dict[int, dict[str, Any]] | None = field(init=False, default=None)

    @property
    def engineer_audit(self):
        if self._engineer_audit is None:
            from ...security_audit import build_paloalto_security_audit
            self._engineer_audit = build_paloalto_security_audit(
                self.config,
                self.analysis.relationships,
                self.analysis.transformations,
            )
        return self._engineer_audit

    def identity_fields(self, item: Any) -> dict[str, Any]:
        if self._identity_fields is None:
            sections = identity_projection("palo_alto", self.config, self.analysis.relationships)
            self._identity_fields = {
                id(source): patch
                for section, patches in sections.items()
                for source, patch in zip(get_panos_collection(self.config, section), patches, strict=True)
            }
        return self._identity_fields.get(id(item), {})

    def __post_init__(self) -> None:
        self.management_access = (
            self.analysis.relationships.management_access
            or InterfaceManagementAccess(self.config.network.management_profiles)
        )
        objects, legacy, scopes = defaultdict(list), defaultdict(list), defaultdict(list)
        for issue in self.analysis.validation.issues:
            object_type = issue.object_type or issue.domain
            if issue.source_identity:
                objects[(object_type, issue.source_identity)].append(issue)
            elif issue.source_name is not None:
                legacy[(object_type, _scope_key(issue.source_scope), issue.source_name, issue.source_path)].append(issue)
            scopes[_scope_key(issue.source_scope)].append(issue)
        self.validation_by_object = {key: tuple(value) for key, value in objects.items()}
        self.validation_legacy = {key: tuple(value) for key, value in legacy.items()}
        self.validation_by_scope = {key: tuple(value) for key, value in scopes.items()}
        self.legacy_owner_counts = Counter()
        self.legacy_name_counts = Counter()
        if legacy:
            typed = [
                item
                for name in (*registered_typed_collections(), "panorama_scopes")
                for item in get_panos_collection(self.config, name)
            ]
            typed.extend(
                route
                for router in self.config.routing.virtual_routers
                for route in router.static_routes or ()
            )
            typed.extend(
                route
                for router in self.config.routing.logical_routers
                for vrf in router.vrfs or ()
                for route in vrf.static_routes or ()
            )
            for item in typed:
                owner = (_scope_key(item.scope), getattr(item, "name", None))
                self.legacy_owner_counts[(*owner, item.source_path)] += 1
                self.legacy_name_counts[owner] += 1
        references = defaultdict(list)
        for resolution in self.analysis.relationships.reference_resolutions:
            references[(resolution.owner_family, resolution.owner_identity)].append(resolution)
        self.references_by_owner = {key: tuple(value) for key, value in references.items()}
        accounting = self.analysis.accounting
        self.typed_paths = set(accounting.typed_paths)
        self.source_domains = accounting.source_domains
        self.extracted_domains = accounting.extracted_domains
        self.domain_statuses = accounting.domain_statuses

    @property
    def config(self): return self.analysis.config

    @property
    def validation(self): return self.analysis.validation

    def issues_for(self, item: Any, object_type: str) -> tuple[Any, ...]:
        exact = self.validation_by_object.get((object_type, source_identity(item)), ()) if self.validation_by_object else ()
        if not self.validation_legacy:
            return exact
        scope, name, path = _scope_key(getattr(item, "scope", None)), getattr(item, "name", None), item.source_path
        legacy = self.validation_legacy.get((object_type, scope, name, path), ()) if self.legacy_owner_counts[(scope, name, path)] == 1 else ()
        fallback = self.validation_legacy.get((object_type, scope, name, None), ()) if self.legacy_name_counts[(scope, name)] == 1 else ()
        return (*exact, *legacy, *fallback)

def _scope_key(scope: PANSourceScope | None) -> tuple | str:
    if scope is None:
        return "<unscoped>"
    prov = tuple(sorted(scope.template_provenance.items())) if scope.template_provenance else ()
    return (
        scope.kind,
        scope.name,
        scope.device_name,
        scope.device_serial,
        scope.vsys,
        scope.device_group,
        scope.parent_device_group,
        scope.template_stack,
        prov,
    )

def _base(context: _PANExcelContext, item: Any, object_type: str) -> dict[str, Any]:
    issues = context.issues_for(item, object_type)
    scope_type, scope_name = _scope(getattr(item, "scope", None))
    row = {**_owner_columns(item), "Name": getattr(item, "name", None), "Scope Type": scope_type, "Scope Name": scope_name,
            "Analysis Status": "REVIEW_REQUIRED" if issues else "NO_VALIDATION_ISSUES",
            "Review Reasons": _text(issue.message for issue in issues),
            "Source Explicit Fields": _text(sorted(getattr(item, "explicit_fields", ()))),
            "Additional Settings": _text(getattr(item, "raw_extra", {})),
            "__review__": bool(issues), "__error__": any(issue.severity == "error" for issue in issues)}
    if object_type == "interface":
        access = context.management_access.fields(item)
        row.update({"Management Access": access["interface_management_access"],
                    "Management Profile Resolution": access.get("management_profile_resolution"),
                    "Management Permitted IPs": _text(access.get("management_permitted_ips"))})
        row.update({"Unit / Subinterface": item.name if getattr(item, "parent", None) is not None else None,
                    "VLAN Tag": getattr(item, "tag", None),
                    "MTU": getattr(item, "mtu", None), "Management Profile": item.management_profile,
                    "Link State": getattr(item, "link_state", None), "Speed": getattr(item, "speed", None),
                    "Duplex": getattr(item, "duplex", None)})
        row["Additional Settings"] = _additional_settings(item.raw_extra, {
            "ipv6_addresses": [address.model_dump(exclude_none=True, exclude_defaults=True,
                                                   exclude={"explicit_fields"})
                               for address in item.ipv6_addresses]
        } if item.ipv6_addresses else {})
    return row

def _owner_columns(item: Any, *, scope=None) -> dict[str, Any]:
    scope = scope or getattr(item, "scope", None)
    return {"Scope Identity": _scope_id(scope), "Source Record": source_identity_text(item),
            "Device": scope.device_name if scope else None,
            "Device Serial": scope.device_serial if scope else None,
            "VSYS": scope.vsys if scope else None, "Device Group": scope.device_group if scope else None,
            "Template": scope.template_provenance.get("template") if scope else None,
            "Template Stack": scope.template_stack if scope else None}

def _simple_rows(context: _PANExcelContext, items: Iterable[Any], object_type: str, fields: dict[str, str]) -> Iterator[dict[str, Any]]:
    for item in items:
        row = _base(context, item, object_type)
        row.update({header: _text(getattr(item, attribute, None)) for header, attribute in fields.items()})
        yield row

def _object_rows(context: _PANExcelContext, items: Iterable[Any], object_type: str, fields: dict[str, str]) -> Iterator[dict[str, Any]]:
    for item in items:
        row = _base(context, item, object_type)
        for header, attribute in fields.items():
            row[header] = _text(getattr(item, attribute, None))
        yield row

def _child_rows(context: _PANExcelContext, parents: Iterable[Any], child_attr: str, object_type: str, fields: dict[str, str], parent_header: str = "Profile", parent_attribute: str = "name") -> Iterator[dict[str, Any]]:
    for parent in parents:
        for child in getattr(parent, child_attr, None) or ():
            row = _base(context, parent, object_type)
            row[parent_header] = getattr(parent, parent_attribute)
            for header, attribute in fields.items():
                row[header] = _text(getattr(child, attribute, None))
            if hasattr(child, "raw_extra"):
                row["Additional Settings"] = _text(child.raw_extra)
            yield row
    return

def _reference_text(context: _PANExcelContext, item: Any, fields: set[str]) -> str:
    values = []
    for result in context.references_by_owner.get(("policy", source_identity(item)), ()):
        if result.owner_field in fields:
            values.append(f"{result.reference_name} -> {_scope_id(result.resolved_target_scope) if result.resolved_target_scope else result.status}")
    return _text(values)

def _reference_evidence(context: _PANExcelContext, item: Any, family: str, *, unresolved_only: bool = False) -> str:
    """Render existing reference resolutions without inferring new relationships."""
    return _text(
        f"{ref.owner_field}: {ref.reference_name} — {ref.status}"
        + (f" [{_scope_id(ref.resolved_target_scope)}]" if ref.resolved_target_scope else "")
        for ref in context.references_by_owner.get((family, source_identity(item)), ())
        if not unresolved_only or ref.status in {"UNRESOLVED", "AMBIGUOUS"}
    )


def _unresolved_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item in context.analysis.relationships.reference_resolutions:
        if item.status not in {"UNRESOLVED", "AMBIGUOUS"}: continue
        source_type, source_name = _scope(item.source_scope)
        resolved_type, resolved_name = _scope(item.resolved_target_scope)
        yield {**_owner_columns(item, scope=item.source_scope), "Source Scope Type": source_type, "Source Scope Name": source_name, "Source Object Type": item.owner_family,
                     "Source Object": item.owner_name, "Field": item.owner_field, "Reference": item.reference_name, "Expected Type": item.expected_family,
                     "Status": item.status, "Resolved Scope": _text(value for value in (resolved_type, resolved_name) if value),
                     "Resolved Object": item.target_source_path, "Reason": item.resolution_reason, "__review__": True, "__error__": item.status == "UNRESOLVED"}
    return

_SOURCE_SHEET = {
    "address": "Addresses",
    "address-group": "Address Groups",
    "service": "Services",
    "service-group": "Service Groups",
    "schedule": "Schedules",
    "policy": "Security Policies",
    "nat": "NAT Rules",
    "interface": "Interfaces",
    "route": "Static Routes - VR",
    "reference": "Unresolved References",
    "security-profile-group": "Security Profile Groups",
    "ike-gateway": "IKE Gateways",
}


def _validation_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for issue in context.validation.issues:
        scope_type, scope_name = _scope(getattr(issue, "source_scope", None))
        target = _SOURCE_SHEET.get(getattr(issue, "object_type", None) or issue.domain)
        if target == "Static Routes - VR" and "logical-router" in (issue.source_path or "").split("/"):
            target = "Static Routes - LR"
        yield {**_owner_columns(issue, scope=issue.source_scope), "Severity": issue.severity, "Domain": issue.domain, "Area": issue.domain, "Object": issue.source_name,
                     "Scope Type": scope_type, "Scope Name": scope_name, "Field": issue.field, "Finding": issue.message,
                     "Source Sheet": target, "__exact_source_record__": bool(issue.source_identity), "__review__": True, "__error__": issue.severity == "error"}
    return

def _inventory_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item in context.config.source_inventory:
        scope = item.scope
        yield {**_owner_columns(item), "Scope Type": scope.kind if scope else None, "Scope Name": scope.name if scope else None, "Device": scope.device_name if scope else None,
                     "Serial": scope.device_serial if scope else None, "Device Group": scope.device_group if scope else None, "Source Path": item.source_path,
                     "Kind": item.kind, "Object": item.name, "Rulebase Position": item.rulebase_position, "Source Order": item.source_order,
                     "Values": _text(item.values), "Extraction Status": _inventory_status(context, item)}

def _inventory_status(context: _PANExcelContext, record: Any) -> str:
    return context.analysis.accounting.inventory_status(record)

def _unsupported_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item in context.config.source_inventory:
        status = _inventory_status(context, item)
        path_parts = item.source_path.split("/")
        under_typed_path = any("/".join(path_parts[:index]) in context.typed_paths for index in range(1, len(path_parts)))
        if status == "EXTRACTED" or (status == "SOURCE_ONLY" and (item.source_path.endswith(("devices/entry", "device-group/entry", "vsys/entry")) or under_typed_path)):
            continue
        issue = next((issue for issue in context.config.extraction_issues if (issue.source_path, issue.source_name, _scope_key(issue.scope), issue.source_order) == (item.source_path, item.name, _scope_key(item.scope), item.source_order)), None)
        reason = f"{issue.exception_type}: {issue.message}" if issue else "typed object retains unstructured source evidence" if status == "PARTIAL" else "no standalone typed source object"
        yield {**_owner_columns(item), "Source Path": item.source_path, "Status": status, "Reason": reason}

def _typed_counts(context: _PANExcelContext) -> dict[str, int]:
    return context.analysis.accounting.typed_counts

def _coverage_rows(context: _PANExcelContext) -> list[dict[str, Any]]:
    return [{"Source Domain": item.domain, "Found": "yes" if item.source_records else "no",
             "Source Records": item.source_records, "Typed Objects": item.typed_objects,
             "Status": item.status, "Unknown Paths": _text(item.unknown_paths), "Notes": None}
            for item in context.analysis.accounting.coverage]

def _source_appendix_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    standalone_paths = {record.source_path for record in context.config.source_inventory
                        if not record.source_path.endswith("/entry")}
    for record in context.config.source_inventory:
        root = record._appendix_element
        if root is None:
            if not record.raw_xml:
                continue
            try:
                root = ET.fromstring(record.raw_xml)
            except ET.ParseError:
                continue
        scope = record.scope
        owner = {**_owner_columns(record), "Scope Type": scope.kind if scope else None,
                 "Scope Name": scope.name if scope else None, "Source Path": record.source_path,
                 "Kind": record.kind, "Object": record.name, "Source Order": record.source_order}
        evidence_order = 0

        def emit(path: str, kind: str, value: str):
            nonlocal evidence_order
            evidence_order += 1
            return {**owner, "Evidence Order": evidence_order, "Evidence Path": path,
                "Evidence Type": kind, "Evidence Value": value}

        def visit(node: ET.Element, path: str, source_path: str):
            for name, value in node.attrib.items():
                yield emit(f"{path}/@{name}", "attribute", value)
            text = (node.text or "").replace("\r", "\n").strip()
            if text:
                yield emit(path, "text", text)
            if not len(node) and not text:
                yield emit(path, "presence", "yes")
            for child in node:
                # Every <entry> has its own inventory record and appendix traversal.
                # Stop here so nested records are not repeated under their parent.
                if child.tag == "entry" or f"{source_path}/{child.tag}" in standalone_paths:
                    continue
                yield from visit(child, f"{path}/{child.tag}", f"{source_path}/{child.tag}")

        yield from visit(root, root.tag, record.source_path)

def _review_summary_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    groups = {}
    for row_number, issue in enumerate(context.validation.issues, start=4):
        key = (issue.severity, issue.domain, _scope_id(issue.source_scope), issue.field, issue.message)
        groups.setdefault(key, []).append(row_number)
    for key, rows in sorted(groups.items(), key=lambda pair: tuple(str(value or "") for value in pair[0])):
        yield {"Severity": key[0], "Area": key[1], "Scope": key[2], "Field": key[3],
               "Finding": key[4], "Occurrences": len(rows),
               "First Detail": f"Config Findings!A{rows[0]}"}
