"""Portable, validated acquisition envelope for vendor-native source text."""

import json
import re
from dataclasses import asdict

from .contracts import CollectedSource, CollectionPart, CollectionStatus
from .registry import collected_source_sanitizers
from .source_limits import SNAPSHOT_MAX_BYTES


FORMAT = "fwmigrate-collection-snapshot-v1"
MAX_BYTES = SNAPSHOT_MAX_BYTES
MAX_PARTS = 500
_JSON_CHUNK_SIZE = 65536
_CTRL_OTHER_RE = re.compile(r"[\x00-\x07\x0b\x0e-\x1f]")
_MAX_JSON_DEPTH = 64


def _utf8_len_exceeds(value: str, limit: int) -> bool:
    """Return True when UTF-8 encoding of value exceeds limit without full copy."""
    if len(value) > limit:
        return True
    if value.isascii():
        return False
    if len(value) * 4 <= limit:
        return False
    total = 0
    for start in range(0, len(value), _JSON_CHUNK_SIZE):
        total += len(value[start : start + _JSON_CHUNK_SIZE].encode("utf-8"))
        if total > limit:
            return True
    return False


def _json_string_encoded_len(value: str, remaining: int) -> int:
    """Exact byte length of json.dumps(value, ensure_ascii=True), aborting early past remaining."""
    if len(value) + 2 > remaining:
        return remaining + 1
    if value.isascii():
        total = (
            len(value)
            + 2
            + value.count('"')
            + value.count("\\")
            + value.count("\n")
            + value.count("\r")
            + value.count("\t")
            + value.count("\b")
            + value.count("\f")
        )
        if total > remaining:
            return total
        if _CTRL_OTHER_RE.search(value) is not None:
            total += 5 * len(_CTRL_OTHER_RE.findall(value))
        return total
    total = 2
    for start in range(0, len(value), _JSON_CHUNK_SIZE):
        chunk = value[start : start + _JSON_CHUNK_SIZE]
        total += len(json.dumps(chunk, ensure_ascii=True)) - 2
        if total > remaining:
            return total
    return total


def _json_value_encoded_size(value, limit: int, *, _depth: int = 0, _seen: set[int] | None = None) -> int:
    """Exact byte length of json.dumps(value, ensure_ascii=True) with early abort past limit."""
    if _depth > _MAX_JSON_DEPTH:
        raise ValueError("Malformed collection snapshot.")
    if isinstance(value, str):
        return _json_string_encoded_len(value, limit)
    if value is None:
        return 4
    if isinstance(value, bool):
        return 4 if value else 5
    if isinstance(value, (int, float)):
        return len(json.dumps(value))
    if isinstance(value, dict):
        if _seen is None:
            _seen = set()
        obj_id = id(value)
        if obj_id in _seen:
            raise ValueError("Malformed collection snapshot.")
        _seen.add(obj_id)
        try:
            total = 2
            if total > limit:
                return total
            first = True
            for key, item in value.items():
                if not isinstance(key, (str, int, float, bool)) and key is not None:
                    raise ValueError("Malformed collection snapshot.")
                if not first:
                    total += 2
                first = False
                if total > limit:
                    return total
                key_str = key if isinstance(key, str) else ("null" if key is None else str(key).lower() if isinstance(key, bool) else str(key))
                total += _json_string_encoded_len(key_str, limit - total) + 2
                if total > limit:
                    return total
                total += _json_value_encoded_size(item, limit - total, _depth=_depth + 1, _seen=_seen)
                if total > limit:
                    return total
            return total
        finally:
            _seen.discard(obj_id)
    if isinstance(value, (list, tuple)):
        if _seen is None:
            _seen = set()
        obj_id = id(value)
        if obj_id in _seen:
            raise ValueError("Malformed collection snapshot.")
        _seen.add(obj_id)
        try:
            total = 2
            if total > limit:
                return total
            first = True
            for item in value:
                if not first:
                    total += 2
                first = False
                if total > limit:
                    return total
                total += _json_value_encoded_size(item, limit - total, _depth=_depth + 1, _seen=_seen)
                if total > limit:
                    return total
            return total
        finally:
            _seen.discard(obj_id)
    raise ValueError("Malformed collection snapshot.")


def validate_snapshot_size(
    value: bytes | bytearray | memoryview | str | dict,
    *,
    max_bytes: int = MAX_BYTES,
    message: str = "Snapshot exceeds the size limit.",
) -> None:
    """Enforce snapshot size limits for bytes, UTF-8 strings, or decoded dictionaries.

    Accounts for UTF-8 byte length, JSON escaping (ensure_ascii=True), metadata,
    parts, warnings, and envelope overhead without serializing the entire object.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        if len(value) > max_bytes:
            raise ValueError(message)
        return
    if isinstance(value, str):
        if _utf8_len_exceeds(value, max_bytes):
            raise ValueError(message)
        return
    if isinstance(value, dict):
        source_text = value.get("source_text")
        if isinstance(source_text, str) and _utf8_len_exceeds(source_text, max_bytes):
            raise ValueError(message)
        if _json_value_encoded_size(value, max_bytes) > max_bytes:
            raise ValueError(message)
        return
    raise ValueError("Malformed collection snapshot.")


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


def _checkpoint_coverage_issue_from_data(payload, metadata, parts):
    """Return a fixed issue code when a parsed Check Point bundle cannot prove full coverage."""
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


def _checkpoint_coverage_issue(source_text, metadata, parts):
    """Return a fixed issue code when Check Point evidence cannot prove full coverage."""
    try:
        payload = json.loads(source_text)
    except Exception:
        return None
    return _checkpoint_coverage_issue_from_data(payload, metadata, parts)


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


def _build_snapshot_envelope(
    source: CollectedSource,
    safe_text: str,
    status: CollectionStatus,
    parts: tuple[CollectionPart, ...],
) -> dict:
    from fwmigrate.sanitization.secret_redaction import sanitize_raw_text, sanitize_source_attributes

    safe_text_bytes = len(safe_text.encode("utf-8"))
    if safe_text_bytes > MAX_BYTES:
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
    validate_snapshot_size(
        snapshot,
        max_bytes=MAX_BYTES,
        message="Collected snapshot exceeds the size limit.",
    )
    return snapshot


def make_snapshot(source: CollectedSource) -> dict:
    safe_text = sanitize_source(source.vendor_id, source.source_text)
    parts = source.parts
    status = source.status
    if source.vendor_id == "cisco_asa":
        status, parts = _mark_asa_partial(status, parts, _asa_coverage_issue(safe_text, source.metadata, parts))
    elif source.vendor_id == "checkpoint":
        status, parts = _mark_checkpoint_partial(status, parts, _checkpoint_coverage_issue(safe_text, source.metadata, parts))
    return _build_snapshot_envelope(source, safe_text, status, parts)


def prepare_collected_snapshot(source: CollectedSource) -> tuple[dict, CollectedSource]:
    """Prepare a server-collected source without serializing and sanitizing it again.

    Only accepts a CollectedSource, never a client-supplied snapshot mapping.
    make_snapshot enforces the serialized size, redaction and coverage checks;
    the shared validator still checks all envelope fields.
    """
    snapshot = make_snapshot(source)
    return snapshot, _parse_snapshot_data(snapshot, prepared=True)


def prepare_collected_bundle_data(source: CollectedSource, bundle: dict) -> tuple[dict, CollectedSource, dict]:
    """Prepare an in-process Check Point export bundle and also return the sanitized dict."""
    if source.vendor_id != "checkpoint":
        raise ValueError("In-process bundle preparation is only supported for Check Point.")
    from fwmigrate.vendors.checkpoint.collection_source import CheckPointCollectedSourceSanitizer

    sanitized = CheckPointCollectedSourceSanitizer().sanitize_data(bundle)
    status, parts = _mark_checkpoint_partial(
        source.status,
        source.parts,
        _checkpoint_coverage_issue_from_data(sanitized, source.metadata, source.parts),
    )
    safe_text = json.dumps(sanitized, ensure_ascii=False, separators=(",", ":"))
    snapshot = _build_snapshot_envelope(source, safe_text, status, parts)
    return snapshot, _parse_snapshot_data(snapshot, prepared=True), sanitized


def prepare_collected_bundle(source: CollectedSource, bundle: dict) -> tuple[dict, CollectedSource]:
    """Prepare an in-process Check Point export bundle without an extra JSON round-trip."""
    snapshot, validated, _sanitized = prepare_collected_bundle_data(source, bundle)
    return snapshot, validated


def parse_snapshot(raw: bytes) -> CollectedSource:
    validate_snapshot_size(raw, max_bytes=MAX_BYTES)
    try:
        data = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Malformed collection snapshot.") from exc
    return _parse_snapshot_data(data)


def parse_snapshot_data(data) -> CollectedSource:
    """Validate and sanitize an already-decoded collection snapshot mapping."""
    return _parse_snapshot_data(data)


def validate_snapshot_envelope(data) -> CollectedSource:
    """Validate snapshot size, identity, metadata, parts and warnings without sanitizing source_text.

    For callers (such as structured JSON snapshot readers) that decode and sanitize
    source_text directly in memory to avoid an extra JSON parse/dump round-trip.
    """
    return _parse_snapshot_data(data, sanitize_text=False)


def _parse_snapshot_data(data, *, prepared=False, sanitize_text=True) -> CollectedSource:
    if not prepared and isinstance(data, dict):
        validate_snapshot_size(data, max_bytes=MAX_BYTES)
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
        if not all(isinstance(item, str) and 0 < len(item) < 256 for item in (vendor, name, method)) or (not name.isprintable() or any(char in name for char in ("/", chr(92), ":")) if vendor == "checkpoint" else not re.fullmatch(r"[A-Za-z0-9_.-]+", name)) or name in {".", ".."}:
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
        safe_warnings = tuple(sanitize_raw_text(warning) for warning in warnings)
        if not sanitize_text:
            return CollectedSource(vendor, source, name, method, status, metadata, parsed_parts, safe_warnings)
        safe_source = sanitize_source(vendor, source)
        if vendor == "cisco_asa":
            status, parsed_parts = _mark_asa_partial(status, parsed_parts, _asa_coverage_issue(safe_source, metadata, parsed_parts))
        elif vendor == "checkpoint":
            status, parsed_parts = _mark_checkpoint_partial(status, parsed_parts, _checkpoint_coverage_issue(safe_source, metadata, parsed_parts))
        return CollectedSource(vendor, safe_source, name, method, status,
                               metadata, parsed_parts, safe_warnings)
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Malformed collection snapshot.") from exc
