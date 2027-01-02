"""Transport-independent security audit, exposure probe, PM lookup, and SSL-to-IPSec services."""

from __future__ import annotations

from typing import Any

from fwmigrate.application.contracts import AnalysisResult, ArtifactResult
from fwmigrate.application.diagnostics_contracts import SUPPORTED_DIAGNOSTIC_VENDORS, SUPPORTED_STATIC_AUDIT_VENDORS
from fwmigrate.application.errors import ValidationError
from fwmigrate.application.source.export import safe_vendor_filename
from fwmigrate.source_reporting import XLSX_MIMETYPE


class DiagnosticsService:
    """Runs security audits, exposure probes, PM checklists, and SSL-to-IPSec analysis."""

    def __init__(self, analysis_cache: Any = None) -> None:
        self.analysis_cache = analysis_cache

    def run_overview(self, entry: AnalysisResult) -> dict[str, Any]:
        """Static device assessment only; never run certificates, hygiene or live probes."""
        vendor = entry.source_vendor
        if vendor not in SUPPORTED_STATIC_AUDIT_VENDORS:
            raise ValidationError("Static security assessment is unsupported for this vendor")

        def build() -> dict[str, Any]:
            analysis = entry.analysis
            if vendor == "cisco_ftd":
                from fwmigrate.vendors.cisco_ftd.security_audit import build_ftd_overview

                return build_ftd_overview(analysis.config)
            if vendor == "fortigate":
                from fwmigrate.vendors.fortigate.security_audit import find_fortigate_exposure, evaluate_fortigate_posture

                config = analysis.extracted.config
                exposure = find_fortigate_exposure(config)
                posture = evaluate_fortigate_posture(config, metadata=analysis.extracted.source_metadata)
            elif vendor == "palo_alto":
                from fwmigrate.vendors.palo_alto.security_audit import find_paloalto_exposure, evaluate_paloalto_posture

                exposure = find_paloalto_exposure(analysis.config, analysis.relationships)
                posture = evaluate_paloalto_posture(analysis.config, analysis.relationships)
            elif vendor == "juniper_srx":
                from fwmigrate.vendors.juniper_srx.security_audit import find_juniper_exposure, evaluate_juniper_posture

                exposure = find_juniper_exposure(analysis.config, analysis.derived)
                posture = evaluate_juniper_posture(analysis.config, analysis.derived)
            else:
                from fwmigrate.vendors.cisco_asa.security_audit import find_asa_exposure, evaluate_asa_posture

                exposure = find_asa_exposure(analysis.config, analysis.derived)
                posture = evaluate_asa_posture(analysis.config, analysis.derived)
            return {"exposure": exposure, "posture": posture}

        overview = (
            self.analysis_cache.get_or_build_derived(
                *entry.cache_key, "diagnostics.overview.v1", build,
            ) if entry.cache_key and self.analysis_cache is not None else build()
        )
        return {"success": True, "vendor": vendor, "source_digest": entry.source_digest,
                "evidence_id": entry.evidence_id, **overview}

    def run_security_audit(self, entry: AnalysisResult) -> dict[str, Any]:
        vendor = entry.source_vendor
        if vendor not in SUPPORTED_STATIC_AUDIT_VENDORS:
            raise ValidationError("Static security assessment is unsupported for this vendor")
        overview = self.run_overview(entry)
        if vendor == "cisco_ftd":
            from fwmigrate.vendors.cisco_ftd.security_audit import build_ftd_security_audit

            audit = build_ftd_security_audit(entry.analysis.config, overview=overview)
        elif vendor == "fortigate":
            from fwmigrate.vendors.fortigate.security_audit import build_fortigate_security_audit

            audit = build_fortigate_security_audit(
                entry.analysis.extracted.config,
                entry.analysis.derived,
                metadata=entry.analysis.extracted.source_metadata,
                overview=overview,
            )
        elif vendor == "palo_alto":
            from fwmigrate.vendors.palo_alto.security_audit import build_paloalto_security_audit

            audit = build_paloalto_security_audit(
                entry.analysis.config,
                entry.analysis.relationships,
                entry.analysis.transformations,
                overview=overview,
            )
        elif vendor == "juniper_srx":
            from fwmigrate.vendors.juniper_srx.security_audit import build_juniper_security_audit

            audit = build_juniper_security_audit(
                entry.analysis.config,
                entry.analysis.derived,
                overview=overview,
            )
        else:
            from fwmigrate.vendors.cisco_asa.security_audit import build_cisco_asa_security_audit

            audit = build_cisco_asa_security_audit(
                entry.analysis.config,
                entry.analysis.derived,
                overview=overview,
            )
        if vendor in {"fortigate", "palo_alto"}:
            from fwmigrate.analysis.objects.duplicates import duplicate_hygiene_findings
            from fwmigrate.application.source.object_evidence import address_rows

            audit["hygiene"]["hygiene_issues"].extend(duplicate_hygiene_findings(address_rows(entry)))
        audit.pop("vpn_health", None)
        return {"success": True, **audit}

    def run_exposure_probe(self, entry: AnalysisResult, *, connect_fn: Any = None) -> dict[str, Any]:
        from fwmigrate.analysis.security.exposure import probe_exposure_targets

        vendor = entry.source_vendor
        if vendor not in SUPPORTED_DIAGNOSTIC_VENDORS:
            raise ValidationError("Security diagnostics support fortigate, palo_alto, cisco_asa, and juniper_srx only")
        if vendor == "fortigate":
            from fwmigrate.vendors.fortigate.security_audit import find_fortigate_exposure

            findings = find_fortigate_exposure(entry.analysis.extracted.config)
        elif vendor == "palo_alto":
            from fwmigrate.vendors.palo_alto.security_audit import find_paloalto_exposure

            findings = find_paloalto_exposure(entry.analysis.config, entry.analysis.relationships)
        elif vendor == "juniper_srx":
            from fwmigrate.vendors.juniper_srx.security_audit import find_juniper_exposure

            findings = find_juniper_exposure(entry.analysis.config, entry.analysis.derived)
        else:
            from fwmigrate.vendors.cisco_asa.security_audit import find_asa_exposure

            findings = find_asa_exposure(entry.analysis.config, entry.analysis.derived)

        probe_result = probe_exposure_targets(findings, connect_fn=connect_fn)
        return {"success": True, "vendor": vendor, **probe_result}

    def evaluate_pm_lookup(self, entry: AnalysisResult) -> dict[str, Any]:
        from fwmigrate.analysis.maintenance.checklist import evaluate_pm_checklist

        vendor = entry.source_vendor
        if vendor not in SUPPORTED_DIAGNOSTIC_VENDORS:
            raise ValidationError("Security diagnostics support fortigate, palo_alto, cisco_asa, and juniper_srx only")
        if vendor == "fortigate":
            return evaluate_pm_checklist(
                vendor,
                entry.analysis.extracted.config,
                entry.analysis.derived,
                metadata=entry.analysis.extracted.source_metadata,
            )
        if vendor == "palo_alto":
            return evaluate_pm_checklist(
                vendor,
                entry.analysis.config,
                entry.analysis.relationships,
            )
        return evaluate_pm_checklist(
            vendor,
            entry.analysis.config,
            entry.analysis.derived,
        )

    def export_pm_lookup_excel(self, entry: AnalysisResult) -> ArtifactResult:
        from fwmigrate.source_reporting.pm_excel import export_pm_checklist_excel

        result = self.evaluate_pm_lookup(entry)
        xlsx_bytes = export_pm_checklist_excel(result)
        return ArtifactResult(
            filename=f"{safe_vendor_filename(entry.source_vendor)}_pm_lookup.xlsx",
            mimetype=XLSX_MIMETYPE,
            content=xlsx_bytes,
        )

    def run_ssl_to_ipsec(self, entry: AnalysisResult, *, vdom: str | None = None, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
        if entry.source_vendor != "fortigate":
            raise ValidationError("SSL-VPN to IPSec assistant supports fortigate only")
        from fwmigrate.vendors.fortigate.ssl_to_ipsec import analyze_fortigate_ssl_to_ipsec

        result = analyze_fortigate_ssl_to_ipsec(
            entry.analysis.extracted.config,
            derived=entry.analysis.derived,
            metadata=entry.analysis.extracted.source_metadata,
            vdom=vdom,
            overrides=overrides,
        )
        return {"success": True, **result}
