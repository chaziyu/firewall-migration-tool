"""Transport-independent security audit, exposure probe, PM lookup, and SSL-to-IPSec services."""

from __future__ import annotations

from typing import Any

from fwmigrate.application.contracts import AnalysisResult, ArtifactResult
from fwmigrate.application.diagnostics_contracts import SUPPORTED_DIAGNOSTIC_VENDORS
from fwmigrate.application.errors import ValidationError
from fwmigrate.application.source.export import safe_vendor_filename
from fwmigrate.source_reporting import XLSX_MIMETYPE


class DiagnosticsService:
    """Runs security audits, exposure probes, PM checklists, and SSL-to-IPSec analysis."""

    def run_security_audit(self, entry: AnalysisResult) -> dict[str, Any]:
        vendor = entry.source_vendor
        if vendor not in SUPPORTED_DIAGNOSTIC_VENDORS:
            raise ValidationError("Security diagnostics support fortigate, palo_alto, cisco_asa, and juniper_srx only")
        if vendor == "fortigate":
            from fwmigrate.vendors.fortigate.security_audit import build_fortigate_security_audit

            audit = build_fortigate_security_audit(
                entry.analysis.extracted.config,
                entry.analysis.derived,
                metadata=entry.analysis.extracted.source_metadata,
            )
        elif vendor == "palo_alto":
            from fwmigrate.vendors.palo_alto.security_audit import build_paloalto_security_audit

            audit = build_paloalto_security_audit(
                entry.analysis.config,
                entry.analysis.derived,
            )
        elif vendor == "juniper_srx":
            from fwmigrate.vendors.juniper_srx.security_audit import build_juniper_security_audit

            audit = build_juniper_security_audit(
                entry.analysis.config,
                entry.analysis.derived,
            )
        else:
            from fwmigrate.vendors.cisco_asa.security_audit import build_cisco_asa_security_audit

            audit = build_cisco_asa_security_audit(
                entry.analysis.config,
                entry.analysis.derived,
            )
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

            findings = find_paloalto_exposure(entry.analysis.config, entry.analysis.derived)
        elif vendor == "juniper_srx":
            from fwmigrate.vendors.juniper_srx.security_audit import find_juniper_exposure

            findings = find_juniper_exposure(entry.analysis.config, entry.analysis.derived)
        else:
            from fwmigrate.vendors.cisco_asa.security_audit import find_asa_exposure

            findings = find_asa_exposure(entry.analysis.config, entry.analysis.derived)

        probe_result = probe_exposure_targets(findings, connect_fn=connect_fn)
        return {"success": True, "vendor": vendor, **probe_result}

    def evaluate_pm_lookup(self, entry: AnalysisResult) -> dict[str, Any]:
        from fwmigrate.analysis.maintenance.checklist import (
            evaluate_cisco_asa_pm_checklist,
            evaluate_fortigate_pm_checklist,
            evaluate_juniper_pm_checklist,
            evaluate_paloalto_pm_checklist,
        )

        vendor = entry.source_vendor
        if vendor not in SUPPORTED_DIAGNOSTIC_VENDORS:
            raise ValidationError("Security diagnostics support fortigate, palo_alto, cisco_asa, and juniper_srx only")
        if vendor == "fortigate":
            return evaluate_fortigate_pm_checklist(
                entry.analysis.extracted.config,
                entry.analysis.derived,
                metadata=entry.analysis.extracted.source_metadata,
            )
        if vendor == "palo_alto":
            return evaluate_paloalto_pm_checklist(
                entry.analysis.config,
                entry.analysis.derived,
            )
        if vendor == "juniper_srx":
            return evaluate_juniper_pm_checklist(
                entry.analysis.config,
                entry.analysis.derived,
            )
        return evaluate_cisco_asa_pm_checklist(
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

    def run_ssl_to_ipsec(self, entry: AnalysisResult, *, vdom: str | None = None) -> dict[str, Any]:
        if entry.source_vendor != "fortigate":
            raise ValidationError("SSL-VPN to IPSec assistant supports fortigate only")
        from fwmigrate.vendors.fortigate.ssl_to_ipsec import analyze_fortigate_ssl_to_ipsec

        result = analyze_fortigate_ssl_to_ipsec(
            entry.analysis.extracted.config,
            metadata=entry.analysis.extracted.source_metadata,
            vdom=vdom,
        )
        return {"success": True, **result}
