"""Transport-independent migration execution for Web and CLI."""

from __future__ import annotations

from typing import Any

from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ConflictError, NotFoundError, ValidationError


class MigrationExecutionService:
    """Coordinates pair-specific migration pipelines for CLI and Web."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def run_cli_pair(
        self,
        *,
        source_vendor: str,
        target_vendor: str,
        input_path: Any,
        output_path: Any,
        zone_map_path: Any = None,
        target_config_path: Any = None,
        output_format: str = "set",
        explicit_pan_options: bool = False,
    ) -> dict[str, Any]:
        pair = (source_vendor.casefold(), target_vendor.casefold())
        if pair not in {("fortigate", "palo_alto"), ("palo_alto", "fortigate")}:
            if self.deps.migration_workflows is None:
                raise NotFoundError("Migration pair is not implemented")
            try:
                workflow = self.deps.migration_workflows.get(source_vendor, target_vendor)
            except KeyError as exc:
                raise NotFoundError("Migration pair is not implemented") from exc
            if explicit_pan_options:
                raise ValidationError("--target-device, --target-intent and --automation-mode are PAN-OS-specific options")
            if not workflow.export_available or workflow.cli_application is None:
                raise ConflictError("Migration pair is registered but its CLI export is not available")
            if output_format not in workflow.supported_formats:
                raise ValidationError(
                    f"Use --format {' or '.join(workflow.supported_formats)} "
                    f"for {workflow.source_vendor} -> {workflow.target_vendor}"
                )
            workflow.cli_application(
                input_path=input_path,
                output_path=output_path,
                format=output_format,
                mapping_path=zone_map_path,
                target_config_path=target_config_path,
            )
            return {"mode": "workflow", "workflow": workflow}
        return {"mode": "legacy_pair", "pair": pair}
