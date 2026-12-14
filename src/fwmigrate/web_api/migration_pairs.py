"""Public discovery and backend recommendations for directional migration workflows."""

from __future__ import annotations

from flask import request

from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.migration.design import MigrationDesignService
from fwmigrate.application.migration.recommendations import (
    apply_vendor_auto_fill_defaults,
    expand_disposition_selection,
    resolve_conversion_status,
)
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

    @app.post("/api/migration/recommendations")
    def migration_recommendations():
        payload = request.get_json(silent=True) or {}
        pair_id = str(payload.get("pair_id") or "")
        fields = payload.get("fields")
        if not isinstance(fields, list):
            return {"success": False, "error": "fields must be a list"}, 400
        return {
            "success": True,
            "fields": apply_vendor_auto_fill_defaults(pair_id, fields),
        }

    @app.post("/api/migration/selection/expand")
    def migration_selection_expand():
        payload = request.get_json(silent=True) or {}
        items = payload.get("items")
        if not isinstance(items, list):
            return {"success": False, "error": "items must be a list"}, 400
        return {
            "success": True,
            "selected_keys": expand_disposition_selection(items),
        }

    @app.post("/api/migration/status")
    def migration_status():
        payload = request.get_json(silent=True) or {}
        plan_status = payload.get("plan_status")
        converted_total = int(payload.get("converted_total") or 0)
        excluded_count = int(payload.get("excluded_count") or 0)
        status, status_label = resolve_conversion_status(
            str(plan_status) if plan_status is not None else None,
            converted_total,
            excluded_count,
        )
        return {
            "success": True,
            "status": status,
            "status_label": status_label,
        }
