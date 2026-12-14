"""Compatibility wrapper for browser-held envelope and artifact integrity checks."""

from fwmigrate.application.migration.artifact_integrity import (
    verify_artifact_payload,
    verify_envelope,
)


def verify_artifact(value):
    verified = verify_artifact_payload(value)
    from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import RenderedMigration

    return RenderedMigration(verified.commands, verified.report)


__all__ = ["verify_artifact", "verify_envelope"]
