"""Application operations for source comparison, lookup and sanitization."""

from __future__ import annotations

from fwmigrate.application.source import RequestSource, SourceApplicationService


class SourceToolsApplicationService:
    def __init__(self, sources: SourceApplicationService) -> None:
        self._sources = sources

    def where_used(self, vendor: str, evidence: dict | RequestSource, query: str) -> dict:
        if vendor not in {"fortigate", "palo_alto"} or not isinstance(query, str) or not query.strip():
            raise ValueError("A supported source vendor and search query are required")
        entry = self._entry(vendor, evidence)
        if vendor == "fortigate":
            from fwmigrate.vendors.fortigate.where_used import search_fortigate_where_used

            result = search_fortigate_where_used(entry.analysis.extracted.config, query)
        else:
            from fwmigrate.vendors.palo_alto.where_used import search_paloalto_where_used

            result = search_paloalto_where_used(entry.analysis.config, query)
        return {"success": True, **result}

    def exposure_probe(self, vendor: str, evidence: dict | RequestSource, *, connect_fn=None) -> dict:
        from fwmigrate.source_reporting.exposure import probe_exposure_targets

        entry = self._entry(vendor, evidence)
        if vendor == "fortigate":
            from fwmigrate.vendors.fortigate.security_audit import find_fortigate_exposure

            findings = find_fortigate_exposure(entry.analysis.extracted.config)
        elif vendor == "palo_alto":
            from fwmigrate.vendors.palo_alto.security_audit import find_paloalto_exposure

            findings = find_paloalto_exposure(entry.analysis.config, entry.analysis.derived)
        else:
            raise ValueError("Exposure probing supports FortiGate and Palo Alto only")
        return {"success": True, "vendor": vendor, **probe_exposure_targets(findings, connect_fn=connect_fn)}

    def _entry(self, vendor: str, evidence: dict | RequestSource) -> RequestSource:
        if isinstance(evidence, RequestSource):
            if evidence.source_vendor != vendor:
                raise ValueError("Source vendor does not match the requested vendor")
            return evidence
        return self._sources.analyze_evidence(vendor, evidence, use_cache=True)

    def config_diff(self, vendor: str, before: dict, after_text: str, after_name: str = "Comparison") -> dict:
        if vendor not in {"fortigate", "palo_alto"} or not isinstance(after_text, str) or not after_text.strip():
            raise ValueError("A supported vendor and comparison configuration are required")
        before_entry = self._sources.analyze_evidence(vendor, before, use_cache=True)
        after_entry = self._sources.analyze_text(vendor, after_text, source_name=after_name, use_cache=True)
        before_name = before_entry.source_name or "Current"
        if vendor == "fortigate":
            from fwmigrate.source_reporting.config_diff import diff_fortigate_configs

            result = diff_fortigate_configs(
                before_entry.analysis.extracted.config, after_entry.analysis.extracted.config,
                before_name=before_name, after_name=after_entry.source_name or "Comparison",
            )
        else:
            from fwmigrate.source_reporting.config_diff import diff_paloalto_configs

            result = diff_paloalto_configs(
                before_entry.analysis.config, after_entry.analysis.config,
                before_name=before_name, after_name=after_entry.source_name or "Comparison",
            )
        return {"success": True, **result}

    def sanitize(self, vendor: str, evidence: dict, options: dict) -> dict:
        from fwmigrate.source_reporting.sanitizer import (
            SanitizeOptions, build_sanitized_diff, normalize_sanitizer_vendor, sanitize_config,
        )

        source = evidence.get("source_text") if isinstance(evidence, dict) else None
        if not isinstance(source, str) or not source.strip():
            raise ValueError("Source configuration is required")
        source_name = str(evidence.get("source_name") or "")[:255]
        vendor_hint = normalize_sanitizer_vendor(vendor)
        result = sanitize_config(source, SanitizeOptions(
            mode=str(options.get("mode") or "secrets_only"),
            shift_private_ips=bool(options.get("shift_private_ips", False)),
            mask_comments=bool(options.get("mask_comments", True)),
            custom_keywords=tuple(str(value).strip() for value in options.get("custom_keywords", [])
                                  if str(value).strip()) if isinstance(options.get("custom_keywords", []), (list, tuple))
                                  else tuple(part.strip() for part in str(options.get("custom_keywords", "")).split(",") if part.strip()),
        ), filename=source_name, vendor=vendor_hint)
        output_name = self._sanitized_filename(source_name, result.vendor)
        diff_lines, diff_truncated = build_sanitized_diff(
            source, result.sanitized_text,
            fromfile=source_name or "original", tofile=output_name,
        )
        return {
            "success": True, "vendor": result.vendor, "mode": result.mode,
            "filename": source_name, "output_filename": output_name,
            "sanitized_text": result.sanitized_text,
            "total_lines": len(result.sanitized_text.splitlines()),
            "diff_lines": diff_lines, "diff_truncated": diff_truncated,
            "counts": result.counts, "mapping": result.mapping,
            "warnings": result.warnings, "parser_valid": result.parser_valid,
            "pre_redacted": True,
        }

    def portable_cli(self, evidence: dict, options: dict) -> dict:
        from pathlib import Path
        from fwmigrate.vendors.fortigate.portable_cli import build_fortigate_portable_cli

        source = evidence.get("source_text") if isinstance(evidence, dict) else None
        if not isinstance(source, str) or not source.strip() or source.lstrip().startswith("<"):
            raise ValueError("A FortiGate configuration is required")
        name = str(evidence.get("source_name") or "")[:255]
        categories = options.get("categories")
        vdoms = options.get("vdoms")
        mapping = options.get("interface_map")
        if categories is not None and not isinstance(categories, list):
            raise ValueError("Categories must be a list")
        if vdoms is not None and not isinstance(vdoms, list):
            raise ValueError("VDOMs must be a list")
        if mapping is not None and not isinstance(mapping, dict):
            raise ValueError("Interface map must be an object")
        result = build_fortigate_portable_cli(
            source, categories=categories, secret_mode=str(options.get("secret_mode") or "comment_todo"),
            vdoms=vdoms, strip_vdom_wrapper=bool(options.get("strip_vdom_wrapper", False)),
            interface_map=mapping,
        )
        path = Path(name or "fortigate.conf")
        return {"success": True, "filename": name,
                "output_filename": f"{path.stem}_portable.cli", **result}

    @staticmethod
    def lifecycle(vendor: str, params: dict) -> dict:
        from fwmigrate.source_reporting.lifecycle import (
            build_fortigate_lifecycle_card, build_paloalto_lifecycle_card,
            evaluate_fortigate_lifecycle, evaluate_paloalto_lifecycle,
        )

        if vendor == "fortigate":
            result = evaluate_fortigate_lifecycle(
                str(params.get("model") or "").strip(),
                str(params.get("firmware") or "").strip(), cache_only=False,
            )
            return {"success": True, "lifecycle": build_fortigate_lifecycle_card(result)}
        if vendor == "palo_alto":
            result = evaluate_paloalto_lifecycle(
                str(params.get("version") or "").strip(),
                is_exact_version=params.get("exact", True) is not False, cache_only=False,
            )
            return {"success": True, "lifecycle": build_paloalto_lifecycle_card(result)}
        raise ValueError("Unsupported lifecycle vendor")

    @staticmethod
    def _sanitized_filename(original_name: str, vendor: str) -> str:
        import os
        from pathlib import Path

        default_name = "config.xml" if vendor == "palo_alto" else "config.conf"
        path = Path(os.path.basename(original_name or "") or default_name)
        extension = path.suffix or (".xml" if vendor == "palo_alto" else ".conf")
        return f"{path.stem}_sanitized{extension}"
