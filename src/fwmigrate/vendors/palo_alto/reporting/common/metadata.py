"""Shared report metadata projection (hostname, serials, version, scopes)."""

from __future__ import annotations

from typing import Any

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity


def extract_report_metadata(context) -> dict[str, Any]:
    """Extract canonical report header metadata from PANReportContext."""
    config = context.config
    serial_numbers = list(
        dict.fromkeys(
            serial.strip()
            for serial in (
                *(item.scope.device_serial if item.scope else None for item in config.system.system_settings),
                *(scope.device_serial for scope in config.scopes),
            )
            if isinstance(serial, str) and serial.strip()
        )
    )
    return {
        "hostname": config.hostname,
        "serial_numbers": tuple(serial_numbers),
        "version": config.detail_version or config.source_version,
        "scopes": tuple(pan_scope_identity(scope) for scope in config.scopes),
        "source_inventory_count": len(config.source_inventory),
        "extraction_issue_count": len(config.extraction_issues),
    }


__all__ = ["extract_report_metadata"]
