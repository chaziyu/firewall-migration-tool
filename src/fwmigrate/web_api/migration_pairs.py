"""Public discovery for directional migration workflows."""

from __future__ import annotations

from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.migration.design import MigrationDesignService
from fwmigrate.conversion.workflow_registry import migration_workflows
from fwmigrate.source_reporting import source_reporters
from fwmigrate.web_support.request_source import build_app_dependencies


def register_migration_pair_routes(app, workflow_registry=migration_workflows) -> None:
    @app.get("/api/migration/pairs")
    def migration_pairs():
        deps = build_application_dependencies(
            base=build_app_dependencies(use_cache=False),
            source_reporters=source_reporters,
            migration_workflows=workflow_registry,
            use_cache=False,
        )
        return {
            "success": True,
            "pairs": MigrationDesignService(deps).list_pairs(),
        }
