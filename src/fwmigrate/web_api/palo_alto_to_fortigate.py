"""Source-only transport for PAN-OS to FortiGate offline conversion."""

from __future__ import annotations

from fwmigrate.web_support.offline_migration import register_offline_migration_routes


def register_palo_alto_to_fortigate_routes(app) -> None:
    register_offline_migration_routes(
        app,
        pair="palo_alto_to_fortigate",
        source_vendor="palo_alto",
        target_label="FortiGate",
        filename="fortigate_config.conf",
        endpoint_prefix="pa_fg",
        trailing_newline=False,
        partial_suffix=False,
        prepare_error="Invalid offline FortiGate preparation inputs.",
        source_digest_getter=lambda artifact: artifact.get("report", {}).get("source_digest"),
    )
