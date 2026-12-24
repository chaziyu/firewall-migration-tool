"""Portable, validated acquisition envelope for vendor-native source text."""

import json
import re
from dataclasses import asdict

from .contracts import CollectedSource, CollectionPart, CollectionStatus
from .registry import collected_source_sanitizers


FORMAT = "fwmigrate-collection-snapshot-v1"
MAX_BYTES = 25_000_000
MAX_PARTS = 500


def _asa_coverage_issue(source_text, metadata, parts):
    """Return a fixed issue code when v1 ASA evidence cannot prove full coverage."""
    if not isinstance(metadata, dict) or not isinstance(metadata.get("multi_context"), bool):
        return "ASA_MODE_UNKNOWN"
    successful = {part.name for part in parts if part.complete and part.status in {"SUCCESS", "SUCCESS_WITH_DATA", "SUCCESS_EMPTY", "EMPTY"}}
    if len({part.name for part in parts}) != len(parts):
        return "ASA_PART_DUPLICATE"
    if not metadata.get("multi_context", False):
        if "running-config" not in successful or re.search(r"(?im)^changeto\s+(?:system|context\s+\S+)\s*$", source_text):
            return "ASA_SINGLE_COVERAGE_INCOMPLETE"
        return None
    declared = re.findall(r"(?im)^\s*context\s+([A-Za-z0-9_.-]+)(?:\s|$)", source_text)
    admins = re.findall(r"(?im)^\s*admin-context\s+([A-Za-z0-9_.-]+)\s*$", source_text)
    expected = set(declared)
    if admins:
        if len(set(admins)) != 1:
            return "ASA_CONTEXT_DECLARATION_CONTRADICTION"
        expected.add(admins[0])
    inventory = re.findall(r"(?im)^\s*!\s*fwmigrate-context-inventory:\s*([A-Za-z0-9_.-]+)\s*$", source_text)
    markers = re.findall(r"(?im)^changeto\s+context\s+([A-Za-z0-9_.-]+)\s*$", source_text)
    has_system = bool(re.search(r"(?im)^changeto\s+system\s*$", source_text))
    if not has_system or "system/running-config" not in successful or "contexts" not in successful:
        return "ASA_SYSTEM_COVERAGE_INCOMPLETE"
    context_part = next(part for part in parts if part.name == "contexts")
    if (not expected or len(declared) != len(set(declared)) or len(inventory) != len(set(inventory))
            or set(inventory) != expected or context_part.count != len(expected)
            or len(markers) != len(set(markers)) or set(markers) != expected):
        return "ASA_CONTEXT_INVENTORY_MISMATCH"
    if any(f"context/{name}/running-config" not in successful for name in expected):
        return "ASA_CONTEXT_COVERAGE_INCOMPLETE"
    for name in expected:
        match = re.search(rf"(?im)^changeto\s+context\s+{re.escape(name)}\s*$", source_text)
        if not match:
            return "ASA_CONTEXT_COVERAGE_INCOMPLETE"
        tail = source_text[match.end():]
        section = re.split(r"(?im)^changeto\s+(?:system|context\s+\S+)\s*$", tail, maxsplit=1)[0]
        if not any(line.strip() and not line.lstrip().startswith(("!", ":")) for line in section.splitlines()):
            return "ASA_CONTEXT_COVERAGE_INCOMPLETE"
    return None


def _mark_asa_partial(status, parts, issue):
    if issue is None:
        return status, parts
    from .contracts import CollectionPart, CollectionStatus

    evidence = list(parts)
    if not any(part.failure_reason == issue for part in evidence):
        if len(evidence) < MAX_PARTS:
            evidence.append(CollectionPart("asa-coverage", "PARTIAL", False, 0, issue))
        elif evidence:
            evidence[-1] = CollectionPart(evidence[-1].name, "PARTIAL", False, evidence[-1].count, issue)
    return CollectionStatus.PARTIAL, tuple(evidence)


def _checkpoint_coverage_issue(source_text, metadata, parts):
    """Return a fixed issue code when Check Point evidence cannot prove full coverage."""
    try:
        payload = json.loads(source_text)
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("format") != "checkpoint-export-v1" and "responses" not in payload:
        return None
    from fwmigrate.vendors.checkpoint.loader import build_rulebase_safety_map, _resolve_scope
    from fwmigrate.vendors.checkpoint.models import CheckPointExportBundle, collection_status_is_success

    try:
        bundle = CheckPointExportBundle.model_validate(payload)
    except Exception:
        return "CHECKPOINT_BUNDLE_INVALID"

    for part in parts:
        if not part.complete and part.status != "UNSUPPORTED_COMMAND":
            return "CHECKPOINT_COVERAGE_INCOMPLETE"

    for record in bundle.collection_completeness.values():
        if record.status.value == "UNSUPPORTED_COMMAND":
            continue
        if not record.complete or not collection_status_is_success(record.status):
            return "CHECKPOINT_COVERAGE_INCOMPLETE"

    safety = build_rulebase_safety_map(bundle)
    if any(not state.complete for state in safety.values()):
        return "CHECKPOINT_RULEBASE_INCOMPLETE"

    scope = _resolve_scope(bundle)
    if scope.ambiguous:
        return "CHECKPOINT_SCOPE_AMBIGUOUS"
    return None


def _mark_checkpoint_partial(status, parts, issue):
    if issue is None:
        return status, parts
    from .contracts import CollectionPart, CollectionStatus

    evidence = list(parts)
    if not any(part.failure_reason == issue for part in evidence):
        if len(evidence) < MAX_PARTS:
            evidence.append(CollectionPart("checkpoint-coverage", "PARTIAL", False, 0, issue))
        elif evidence:
            evidence[-1] = CollectionPart(evidence[-1].name, "PARTIAL", False, evidence[-1].count, issue)
    return CollectionStatus.PARTIAL, tuple(evidence)


def _unsafe_keys(value) -> bool:
    from fwmigrate.sanitization.secret_redaction import is_sensitive_key

    if isinstance(value, dict):
        return any(is_sensitive_key(str(key)) or _unsafe_keys(item) for key, item in value.items())
    if isinstance(value, list):
        return any(_unsafe_keys(item) for item in value)
    return False


def sanitize_source(vendor_id: str, source_text: str) -> str:
    from .builtin import register_builtin_source_sanitizers

    register_builtin_source_sanitizers()
    return collected_source_sanitizers.get(vendor_id).sanitize(source_text)


def make_snapshot(source: CollectedSource) -> dict:
    from fwmigrate.sanitization.secret_redaction import sanitize_raw_text, sanitize_source_attributes

    safe_text = sanitize_source(source.vendor_id, source.source_text)
    parts = source.parts
    status = source.status
    if source.vendor_id == "cisco_asa":
        status, parts = _mark_asa_partial(status, parts, _asa_coverage_issue(safe_text, source.metadata, parts))
    elif source.vendor_id == "checkpoint":
        status, parts = _mark_checkpoint_partial(status, parts, _checkpoint_coverage_issue(safe_text, source.metadata, parts))
    if len(safe_text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Collected source exceeds the snapshot size limit.")
    if len(parts) > MAX_PARTS:
        raise ValueError("Collected snapshot contains too many resource parts.")
    snapshot = {
        "format": FORMAT,
        "vendor_id": source.vendor_id,
        "source_name": source.source_name,
        "collection_method": source.method,
        "status": status.value,
        "metadata": sanitize_source_attributes(source.metadata),
        "parts": [asdict(part) for part in parts],
        "warnings": [sanitize_raw_text(warning)[:200] for warning in source.warnings[:100]],
        "source_text": safe_text,
    }
    if len(json.dumps(snapshot).encode("utf-8")) > MAX_BYTES:
        raise ValueError("Collected snapshot exceeds the size limit.")
    return snapshot


def prepare_collected_snapshot(source: CollectedSource) -> tuple[dict, CollectedSource]:
    """Prepare a server-collected source without serializing and sanitizing it again.

    Only accepts a CollectedSource, never a client-supplied snapshot mapping.
    make_snapshot enforces the serialized size, redaction and coverage checks;
    the shared validator still checks all envelope fields.
    """
    snapshot = make_snapshot(source)
    return snapshot, _parse_snapshot_data(snapshot, prepared=True)


def parse_snapshot(raw: bytes) -> CollectedSource:
    if len(raw) > MAX_BYTES:
        raise ValueError("Snapshot exceeds the size limit.")
    try:
        data = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Malformed collection snapshot.") from exc
    return _parse_snapshot_data(data)


def _parse_snapshot_data(data, *, prepared=False) -> CollectedSource:
    try:
        if not isinstance(data, dict) or data.get("format") != FORMAT:
            raise ValueError("Unsupported snapshot format or version.")
        vendor = data["vendor_id"]
        status = CollectionStatus(data["status"])
        if status == CollectionStatus.FAILED:
            raise ValueError("A failed collection has no usable snapshot.")
        source = data["source_text"]
        if not isinstance(source, str) or not source.strip():
            raise ValueError("Snapshot source_text is required.")
        name, method = data["source_name"], data["collection_method"]
        if not all(isinstance(item, str) and 0 < len(item) < 256 for item in (vendor, name, method)) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or name in {".", ".."}:
            raise ValueError("Snapshot identity is invalid.")
        metadata, parts, warnings = data.get("metadata", {}), data.get("parts", []), data.get("warnings", [])
        allowed_metadata = {"domain", "package"} | (
            {"multi_context", "software_version", "platform", "firewall_mode", "failover_state"}
            if vendor == "cisco_asa"
            else {"management_mode", "fmc_version", "scope", "configuration_state", "pending_changes", "collection_status"}
            if vendor == "cisco_ftd"
            else {"layer", "gateway", "api_version", "collection_scope"}
            if vendor == "checkpoint"
            else set()
        )
        def _valid_scope_meta(value):
            return (
                isinstance(value, dict)
                and set(value) <= {"type", "domain_id", "device_ids"}
                and not _unsafe_keys(value)
                and (value.get("type") is None or (isinstance(value["type"], str) and len(value["type"]) <= 64))
                and (value.get("domain_id") is None or (isinstance(value["domain_id"], str) and len(value["domain_id"]) <= 256))
                and (
                    value.get("device_ids") is None
                    or (
                        isinstance(value["device_ids"], list)
                        and len(value["device_ids"]) <= 500
                        and all(isinstance(item, str) and len(item) <= 256 for item in value["device_ids"])
                    )
                )
            )
        if not isinstance(metadata, dict) or set(metadata) - allowed_metadata or _unsafe_keys(metadata) or any(
            not isinstance(value, bool) if key == "multi_context" else
            not _valid_scope_meta(value) if key == "scope" else
            value is not None and (not isinstance(value, str) or len(value) > 256)
            for key, value in metadata.items()
        ):
            raise ValueError("Snapshot metadata is unsafe.")
        if not isinstance(parts, list) or len(parts) > MAX_PARTS or not isinstance(warnings, list) or len(warnings) > 100:
            raise ValueError("Snapshot parts or warnings are invalid.")
        parsed_parts = tuple(CollectionPart(**part) for part in parts)
        if any(not isinstance(part.name, str) or not re.fullmatch(r"[A-Za-z0-9_./-]{1,256}", part.name) or part.status not in {"SUCCESS", "EMPTY", "PARTIAL", "FAILED", "SUCCESS_WITH_DATA", "SUCCESS_EMPTY", "UNSUPPORTED_COMMAND", "PERMISSION_DENIED", "API_ERROR", "TRANSPORT_ERROR", "NOT_ATTEMPTED"} or not isinstance(part.complete, bool) or (part.count is not None and (not isinstance(part.count, int) or part.count < 0)) or (part.failure_reason is not None and (not isinstance(part.failure_reason, str) or not re.fullmatch(r"[A-Z_]{1,40}", part.failure_reason))) for part in parsed_parts):
            raise ValueError("Snapshot parts are invalid.")
        if any(not isinstance(warning, str) or len(warning) > 200 for warning in warnings):
            raise ValueError("Snapshot warnings are invalid.")
        from fwmigrate.sanitization.secret_redaction import sanitize_raw_text

        if prepared:
            # This mapping was created by make_snapshot in this process.
            # External snapshots always use the untrusted path below.
            return CollectedSource(vendor, source, name, method, status, metadata, parsed_parts, tuple(warnings))
        safe_source = sanitize_source(vendor, source)
        if vendor == "cisco_asa":
            status, parsed_parts = _mark_asa_partial(status, parsed_parts, _asa_coverage_issue(safe_source, metadata, parsed_parts))
        elif vendor == "checkpoint":
            status, parsed_parts = _mark_checkpoint_partial(status, parsed_parts, _checkpoint_coverage_issue(safe_source, metadata, parsed_parts))
        return CollectedSource(vendor, safe_source, name, method, status,
                               metadata, parsed_parts, tuple(sanitize_raw_text(warning) for warning in warnings))
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Malformed collection snapshot.") from exc
