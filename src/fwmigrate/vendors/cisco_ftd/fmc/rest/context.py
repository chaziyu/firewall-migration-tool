"""Shared parsing context and helper utilities for Cisco FMC bundle extraction."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ...model import (
    CiscoFTDCollectionMetadata,
    CiscoFTDCollectionPart,
    CiscoFTDReference,
)
from ...model.evidence.provenance import (
    CiscoFTDSourceProvenance,
    source_provenance_attributes,
)
from ...model.scope import CiscoFTDSourceScope

_RECOGNIZED_REF_KEYS = {"id", "name", "type", "objectType", "value"}


def items_of(value: Any) -> list[dict]:
    """Extract list-of-dict records from an FMC list or {items: [...]} envelope."""
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, dict) and isinstance(value.get("items"), list):
        return [item for item in value["items"] if isinstance(item, dict)]
    return []


def reference(value: Any) -> CiscoFTDReference | None:
    """Parse a single FMC reference dict or string into a CiscoFTDReference."""
    if isinstance(value, dict):
        if not _RECOGNIZED_REF_KEYS.intersection(value):
            return None
        return CiscoFTDReference(
            source_id=str(value["id"]) if value.get("id") is not None else None,
            name=str(value["name"]) if value.get("name") is not None else None,
            source_type=value.get("type") or value.get("objectType"),
            value=value.get("value"),
            source_attributes=sanitize_source_attributes(
                {key: item for key, item in value.items() if key not in _RECOGNIZED_REF_KEYS}
            ),
        )
    if isinstance(value, str) and value:
        return CiscoFTDReference(name=value)
    return None


def refs(value: Any) -> list[CiscoFTDReference] | None:
    """Parse an FMC reference list or {objects, literals} container."""
    if isinstance(value, dict) and ("objects" in value or "literals" in value):
        objects, literals = value.get("objects", []), value.get("literals", [])
        if not isinstance(objects, list) or not isinstance(literals, list):
            return None
        value = [*objects, *literals]
    elif isinstance(value, dict) and _RECOGNIZED_REF_KEYS.intersection(value):
        value = [value]
    elif not isinstance(value, list):
        return None
    if any(
        not isinstance(item, (dict, str))
        or (isinstance(item, dict) and not _RECOGNIZED_REF_KEYS.intersection(item))
        for item in value
    ):
        return None
    parsed = [reference(item) for item in value]
    return parsed if all(item is not None for item in parsed) else None


def refs_field(item: dict, *keys: str) -> list[CiscoFTDReference] | None:
    key = next((candidate for candidate in keys if candidate in item), None)
    return refs(item[key]) if key is not None else None


def ref_field(item: dict, *keys: str) -> CiscoFTDReference | None:
    key = next((candidate for candidate in keys if candidate in item), None)
    value = item.get(key) if key is not None else None
    if value is None:
        return None
    return reference(value)


def acp_refs(item: dict, key: str) -> list[CiscoFTDReference] | None:
    if key not in item:
        return None
    value = item[key]
    if isinstance(value, dict) and ("objects" in value or "literals" in value):
        return refs(value)
    if isinstance(value, dict) and not _RECOGNIZED_REF_KEYS.intersection(value):
        return None
    return refs(value)


def override_metadata(item: dict) -> dict | None:
    found = {key: value for key, value in item.items() if "override" in key.lower()}
    return sanitize_source_attributes(found) or None


def object_ownership_fields(ctx: "FMCParsingContext", item: dict) -> dict[str, Any]:
    """Extract verified domain ownership, system-defined status, and overridable flag."""
    metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    domain = metadata.get("domain") if isinstance(metadata.get("domain"), dict) else {}
    read_only = metadata.get("readOnly") if isinstance(metadata.get("readOnly"), dict) else {}
    is_system: bool | None = None
    if isinstance(item.get("isSystemDefined"), bool):
        is_system = item["isSystemDefined"]
    elif isinstance(read_only.get("state"), bool):
        is_system = read_only["state"]
    return {
        "owner_domain_id": str(domain["id"]) if domain.get("id") is not None else ctx.domain_id,
        "owner_domain_name": str(domain["name"]) if domain.get("name") is not None else ctx.domain_name,
        "is_system_defined": is_system,
        "overridable": item.get("overridable") if isinstance(item.get("overridable"), bool) else None,
    }


@dataclass(frozen=True)
class FMCParsingContext:
    """Centralized domain, device, version, and provenance metadata for FMC extraction."""

    payload: dict[str, Any]
    objects: dict[str, list[dict]]
    source_objects: dict[str, Any]
    domain_id: str | None
    domain_name: str | None
    context: str | None
    plane: str
    fmc_version: str | None
    scope: dict[str, Any] | None
    collection: dict[str, Any]
    collection_provided: bool
    collection_metadata: CiscoFTDCollectionMetadata

    @classmethod
    def from_payload(cls, payload: dict[str, Any], objects: dict[str, list[dict]]) -> "FMCParsingContext":
        domain = payload.get("domain") if isinstance(payload.get("domain"), dict) else {}
        domain_id = domain.get("id") or payload.get("domainUUID")
        domain_name = domain.get("name")
        context = f"fmc:{domain_name}" if domain_name else None
        collection = payload.get("collection")
        collection_provided = isinstance(collection, dict)
        collection_dict = collection if collection_provided else {}
        collection_metadata = CiscoFTDCollectionMetadata(
            status=str(collection_dict.get("status") or "UNKNOWN"),
            provided=collection_provided,
            parts=[
                CiscoFTDCollectionPart(
                    name=str(part.get("name", "unknown")),
                    status=str(part.get("status", "UNKNOWN")),
                    complete=part.get("complete", False),
                    count=part.get("count"),
                    failure_reason=part.get("failure_reason"),
                )
                for part in items_of(collection_dict.get("parts"))
            ],
        )
        source_objects = payload.get("objects") if isinstance(payload.get("objects"), dict) else {}
        scope = payload.get("scope") if isinstance(payload.get("scope"), dict) else None
        return cls(
            payload=payload,
            objects=objects,
            source_objects=source_objects,
            domain_id=domain_id,
            domain_name=domain_name,
            context=context,
            plane="fmc-rest-bundle",
            fmc_version=payload.get("fmc_version"),
            scope=scope,
            collection=collection_dict,
            collection_provided=collection_provided,
            collection_metadata=collection_metadata,
        )

    def record(
        self,
        item: dict,
        index: int,
        cls,
        *,
        source_path: str,
        parent_keys: tuple[str, ...] = (),
        **values,
    ):
        configured_name = item.get("name")
        item_name = str(configured_name) if configured_name is not None else None
        source_name_explicit = "name" in item
        source_attributes = values.pop("source_attributes", {})
        if not isinstance(source_attributes, dict):
            source_attributes = {}
        attributes = {
            "provenance": "FMC REST",
            "domain_id": self.domain_id,
            "source_name_explicit": source_name_explicit,
        }
        if not source_name_explicit:
            attributes["internal_record_key"] = (
                f"id:{item['id']}" if item.get("id") is not None else f"collection-index:{index}"
            )
        attributes.update(source_attributes)
        device_id = source_attributes.get("device_id", values.get("device_id"))
        if device_id is None:
            device_id = values.get("device_id")
        domain_id = source_attributes.get("domain_id")
        if domain_id is None:
            domain_id = self.domain_id
        ownership_is_explicit = "source_ownership" in source_attributes or "ownership" in source_attributes
        ownership = source_attributes.get("source_ownership", source_attributes.get("ownership"))
        if ownership_is_explicit:
            if ownership not in {"global", "domain", "device", "unknown"}:
                ownership = "unknown"
        else:
            ownership = "device" if device_id else "domain" if domain_id else "unknown"
        if (ownership == "domain" and not domain_id) or (ownership == "device" and not device_id):
            ownership = "unknown"
        scope = CiscoFTDSourceScope(
            ownership=ownership,
            domain_id=(str(domain_id) if domain_id is not None and ownership != "global" else None),
            device_id=(str(device_id) if device_id is not None and ownership != "global" else None),
            source_context=self.context,
        )
        derived_parent_keys = tuple(
            str(value)
            for key, value in source_attributes.items()
            if key.startswith("parent_") and key.endswith("_id") and value is not None
        )
        resolved_parent_keys = tuple(dict.fromkeys((*parent_keys, *derived_parent_keys)))
        attributes.update(source_provenance_attributes(CiscoFTDSourceProvenance(
            source_plane=self.plane,
            source_path=source_path,
            table_or_resource_kind=cls.__name__,
            record_position=index,
            parent_keys=resolved_parent_keys,
            scope=scope,
        )))
        raw_extra = values.pop("raw_extra", sanitize_source_attributes(item))
        return cls(
            name=item_name,
            source_id=str(item.get("id") or "") or None,
            source_plane=self.plane,
            source_context=self.context,
            domain_id=self.domain_id,
            raw_extra=raw_extra,
            source_attributes=attributes,
            **values,
        )

    def ra_record(
        self,
        item: dict,
        index: int,
        cls,
        fields: dict[str, tuple[str, tuple[str, ...]]],
        *,
        source_path: str,
        parent_keys: tuple[str, ...] = (),
        **extra,
    ):
        """Promote only keys present in the FMC payload; keep other safe evidence."""
        values, explicit = {}, []
        for target, (kind, keys) in fields.items():
            key = next((candidate for candidate in keys if candidate in item), None)
            if key is None:
                continue
            value = item[key]
            parsed = refs(value) if kind == "refs" and value is not None else None
            if kind == "refs" and value is not None and parsed is None:
                continue
            values[target] = (
                parsed
                if kind == "refs"
                else (
                    reference(value)
                    if kind == "ref" and value is not None
                    else sanitize_source_attributes(value)
                )
            )
            explicit.append(target)
        return self.record(
            item,
            index,
            cls,
            source_path=source_path,
            parent_keys=parent_keys,
            **values,
            **extra,
            explicit_fields=explicit,
        )

    def object_records(self, key: str, cls) -> list:
        return [
            self.record(item, i, cls, source_path=f"objects/{key}")
            for i, item in enumerate(self.objects.get(key, []), 1)
        ]
