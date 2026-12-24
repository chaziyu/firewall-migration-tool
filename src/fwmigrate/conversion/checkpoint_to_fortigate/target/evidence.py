"""Read sanitized native FortiOS target records; absence is never completeness."""

from collections import Counter
import hashlib
import json


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def build_target_evidence(analysis, source_text, metadata, options):
    if not isinstance(source_text, str):
        raise ValueError("FortiGate target comparison requires sanitized source configuration")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("FortiGate target metadata must be an object")

    extracted = getattr(analysis, "extracted", None)
    if extracted is None:
        raise ValueError("Invalid FortiGate target analysis")

    records = tuple(getattr(extracted, "source_objects", ()) or ())
    keys = [(r.cli_scope, r.vdom, r.source_path, r.object_name) for r in records]
    duplicates = {key for key, count in Counter(keys).items() if count > 1}
    version = getattr(getattr(extracted, "source_metadata", None), "fortios_version", None)
    if version and version != options.target_version:
        raise ValueError(f"FortiGate target snapshot version '{version}' does not match '{options.target_version}'")

    return {
        "digest": _digest({"source": source_text, "metadata": metadata or {}}),
        "records": records,
        "duplicates": duplicates,
        "version": version,
        "validation_errors": any(
            getattr(i, "severity", "") == "error" for i in getattr(getattr(analysis, "validation", None), "issues", ())
        ),
    }
