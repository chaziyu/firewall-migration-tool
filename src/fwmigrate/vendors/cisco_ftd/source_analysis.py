"""Cisco FTD source plane selection and report analysis."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .derived import FTDDerivedViews, build_ftd_derived_views
from .model import CiscoFTDConfig
from .cli.parser import CiscoFTDParser
from .source_accounting import account_cli_sections, account_fmc_snapshot, project_collection_completeness, source_count
from .source_inventory import build_ftd_source_inventory
from .validation import FTDValidationResult, validate_ftd_config
from fwmigrate.extraction.models import ExtractionStatus, SourceSectionResult
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text


def _sanitize(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_raw_text(value)
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    if isinstance(value, dict):
        return {key: _sanitize(item) for key, item in value.items()}
    fields = getattr(type(value), "model_fields", None)
    if fields is not None:
        for name in fields:
            setattr(value, name, _sanitize(getattr(value, name)))
    return value


@dataclass(frozen=True)
class FTDSourceResult:
    config: CiscoFTDConfig
    source_sections: list[Any]
    inventory_items: list[Any]
    unsupported_items: list[Any]
    derived: FTDDerivedViews
    validation: FTDValidationResult


def _text_source(text: str) -> CiscoFTDConfig:
    config = CiscoFTDParser(text).parse_raw()
    config.input_source_type = config.source_plane = "ftd-text-evidence"
    config.source_metadata = {"authoritative": "device CLI/text evidence"}
    return config


def _decode_top_level_json(text: str) -> dict[str, Any] | None:
    if not isinstance(text, str):
        return None
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped.startswith("{"):
        return None
    import json

    try:
        payload = json.loads(stripped)
    except (TypeError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def extract_cisco_ftd_source(text: str) -> FTDSourceResult:
    from .fdm.fdm_adapter import CiscoFDMBundleParser, is_fdm_bundle_payload
    from .fmc.fmc_adapter import CiscoFMCBundleParser
    from .ingestion import detect_fmc_payload_format, is_fmc_bundle_payload, read_fmc_snapshot

    fmc_payload: dict[str, Any] | None = None
    decoded_top = _decode_top_level_json(text)
    fmc_format = detect_fmc_payload_format(decoded_top) if decoded_top is not None else None
    if decoded_top is not None and (fmc_format is not None or is_fmc_bundle_payload(decoded_top)):
        snapshot_read = read_fmc_snapshot("", include_bundle_json=False, payload=decoded_top)
        fmc_payload = snapshot_read.payload
        config = CiscoFMCBundleParser("", payload=fmc_payload).parse_source()
        if snapshot_read.collected is not None:
            meta = snapshot_read.collected.metadata
            if meta.get("fmc_version") and "fmc_version" not in config.source_metadata:
                config.source_metadata["fmc_version"] = meta["fmc_version"]
            if meta.get("configuration_state") and "configuration_state" not in config.source_metadata:
                config.source_metadata["configuration_state"] = meta["configuration_state"]
            if meta.get("scope") and "scope" not in config.source_metadata:
                config.source_metadata["scope"] = meta["scope"]
        sections = []
    elif decoded_top is not None and is_fdm_bundle_payload(decoded_top):
        config = CiscoFDMBundleParser("", payload=decoded_top).parse_source()
        collection_status = config.collection_metadata.status
        incomplete_parts = any(not part.complete or part.status not in {"SUCCESS", "EMPTY"}
                               for part in config.collection_metadata.parts)
        sections = [SourceSectionResult(path="fdm/source", source_context=config.source_metadata.get("domain_name"),
                                         status=(ExtractionStatus.PARTIAL if incomplete_parts or collection_status in {"PARTIAL", "FAILED"}
                                                 else ExtractionStatus.UNKNOWN if collection_status == "UNKNOWN" else
                                                 ExtractionStatus.PARTIAL if config.unsupported_evidence else ExtractionStatus.EXTRACTED),
                                         object_count_source=source_count(config), object_count_parsed=source_count(config),
                                         object_count_extracted=source_count(config))]
    else:
        config = _text_source(text)
        sections = account_cli_sections(text, config)
    config = _sanitize(config)
    derived = build_ftd_derived_views(config)
    inventory_items = build_ftd_source_inventory(config)
    if config.source_plane == "fmc-rest-bundle":
        sections, fmc_summary = account_fmc_snapshot(
            fmc_payload, config, derived, inventory_count=len(inventory_items)
        )
        config.source_metadata["completeness_dimensions"] = fmc_summary["dimensions"]
        config.source_metadata["extraction_accounting"] = fmc_summary["accounting"]
    project_collection_completeness(config, sections)
    validation = validate_ftd_config(config, derived)
    return FTDSourceResult(config, sections, inventory_items, config.unsupported_evidence, derived, validation)


