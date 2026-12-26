"""Shared source-only HTTP workflow for the two Cisco ASA destinations."""

from __future__ import annotations

from fwmigrate.web_support.offline_migration import register_offline_migration_routes


def register_asa_routes(app, pair: str, target: str, filename: str) -> None:
    register_offline_migration_routes(
        app,
        pair=pair,
        source_vendor="cisco_asa",
        target_label=target,
        filename=filename,
        trailing_newline=True,
        partial_suffix=True,
        prepare_error=f"Invalid offline Cisco ASA to {target} preparation inputs.",
    )
