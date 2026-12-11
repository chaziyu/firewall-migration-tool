"""Application operations for source-backed, offline diagnostics."""

from __future__ import annotations

from fwmigrate.application.source import SourceApplicationService


class DiagnosticsApplicationService:
    """Run diagnostics against a shared source analysis without Flask context."""

    def __init__(self, sources: SourceApplicationService) -> None:
        self._sources = sources

    def _entry(self, vendor: str, source_digest: str, source_name: str | None = None):
        if vendor not in {"fortigate", "palo_alto"}:
            raise ValueError("Diagnostics support fortigate and palo_alto only")
        return self._sources.analyze_digest(vendor, source_digest, source_name=source_name)

    def security_audit(self, vendor: str, source_digest: str, *, source_name: str | None = None) -> dict:
        return self.security_audit_entry(vendor, self._entry(vendor, source_digest, source_name))

    @staticmethod
    def security_audit_entry(vendor: str, entry) -> dict:
        if vendor == "fortigate":
            from fwmigrate.vendors.fortigate.security_audit import build_fortigate_security_audit

            result = build_fortigate_security_audit(
                entry.analysis.extracted.config,
                entry.analysis.derived,
                metadata=entry.analysis.extracted.source_metadata,
            )
        else:
            from fwmigrate.vendors.palo_alto.security_audit import build_paloalto_security_audit

            result = build_paloalto_security_audit(entry.analysis.config, entry.analysis.derived)
        result.pop("vpn_health", None)
        return result

    def pm_lookup(self, vendor: str, source_digest: str, *, source_name: str | None = None) -> dict:
        return self.pm_lookup_entry(vendor, self._entry(vendor, source_digest, source_name))

    @staticmethod
    def pm_lookup_entry(vendor: str, entry) -> dict:
        from fwmigrate.source_reporting.pm_checklist import (
            evaluate_fortigate_pm_checklist,
            evaluate_paloalto_pm_checklist,
        )

        if vendor == "fortigate":
            return evaluate_fortigate_pm_checklist(
                entry.analysis.extracted.config,
                entry.analysis.derived,
                metadata=entry.analysis.extracted.source_metadata,
            )
        return evaluate_paloalto_pm_checklist(entry.analysis.config, entry.analysis.derived)

    def export_pm_lookup(self, vendor: str, source_digest: str, *, source_name: str | None = None) -> bytes:
        return self.export_pm_lookup_entry(vendor, self._entry(vendor, source_digest, source_name))

    @staticmethod
    def export_pm_lookup_entry(vendor: str, entry) -> bytes:
        from fwmigrate.source_reporting.pm_checklist import export_pm_checklist_excel

        return export_pm_checklist_excel(DiagnosticsApplicationService.pm_lookup_entry(vendor, entry))

    def ssl_to_ipsec(
        self, vendor: str, source_digest: str, *, source_name: str | None = None, vdom: str | None = None
    ) -> dict:
        if vendor != "fortigate":
            raise ValueError("SSL-VPN to IPSec assistant supports fortigate only")
        return self.ssl_to_ipsec_entry(self._sources.analyze_digest(vendor, source_digest, source_name=source_name), vdom=vdom)

    @staticmethod
    def ssl_to_ipsec_entry(entry, *, vdom: str | None = None) -> dict:
        from fwmigrate.vendors.fortigate.ssl_to_ipsec import analyze_fortigate_ssl_to_ipsec

        return analyze_fortigate_ssl_to_ipsec(
            entry.analysis.extracted.config,
            metadata=entry.analysis.extracted.source_metadata,
            vdom=vdom,
        )
