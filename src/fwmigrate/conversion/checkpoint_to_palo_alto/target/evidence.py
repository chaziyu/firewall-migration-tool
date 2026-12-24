"""Validated native PAN-OS 11.1 XML target evidence."""

import hashlib
import json


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def build_target_evidence(analysis, source_text, metadata, options):
    if not isinstance(source_text, str):
        raise ValueError("PAN-OS target comparison requires sanitized source XML")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("PAN-OS target metadata must be an object")

    cfg = getattr(analysis, "config", None)
    if cfg is None:
        raise ValueError("Invalid PAN-OS target analysis")

    scopes = tuple(getattr(cfg, "scopes", ()) or ())
    is_panorama = any(getattr(s, "kind", None) in {"device-group", "template", "template-stack"} for s in scopes)
    if is_panorama:
        raise ValueError("Panorama target snapshots are not supported; standalone PAN-OS 11.1 XML is required")

    version = getattr(cfg, "source_version", None) or getattr(cfg, "detail_version", None) or ""
    if version and not str(version).startswith("11.1"):
        raise ValueError("Target PAN-OS snapshot version must be 11.1")

    vsys_names = {
        getattr(s, "vsys", None) or getattr(s, "name", None)
        for s in scopes
        if getattr(s, "kind", None) == "vsys"
    }
    if vsys_names and options.target_vsys not in vsys_names:
        raise ValueError(f"Target VSYS '{options.target_vsys}' not found in PAN-OS snapshot")

    return {
        "config": cfg,
        "addresses": list(getattr(cfg, "addresses", ()) or ()),
        "address_groups": list(getattr(cfg, "address_groups", ()) or ()),
        "services": list(getattr(cfg, "services", ()) or ()),
        "service_groups": list(getattr(cfg, "service_groups", ()) or ()),
        "security_rules": list(getattr(cfg, "security_rules", ()) or ()),
        "nat_rules": list(getattr(cfg, "nat_rules", ()) or ()),
        "digest": _digest({"source": source_text, "metadata": metadata or {}}),
    }
