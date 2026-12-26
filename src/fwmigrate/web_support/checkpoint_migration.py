"""Shared source-only HTTP workflow for the two Check Point destinations."""

from __future__ import annotations

from fwmigrate.web_support.offline_migration import register_offline_migration_routes


def register_checkpoint_routes(app, pair: str, target: str, filename: str) -> None:
    register_offline_migration_routes(
        app,
        pair=pair,
        source_vendor="checkpoint",
        target_label=target,
        filename=filename,
        trailing_newline=True,
        partial_suffix=False,
        prepare_error="Invalid offline Check Point preparation inputs.",
    )
