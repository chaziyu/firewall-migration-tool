"""Transport for signed offline Check Point R81 to Palo Alto PAN-OS 11.1 exports."""

from functools import lru_cache
import io
import zipfile

from flask import Response, jsonify, request, send_file

from fwmigrate.source_reporting import source_reporters
from fwmigrate.application.migration.artifact_integrity import verify_envelope
from fwmigrate.web_support.request_source import (
    _require_complete_collection,
    analyze_request_source,
    cached_migration_review,
    resolve_entry_source_text,
)


@lru_cache(maxsize=1)
def _app():
    import fwmigrate.conversion.checkpoint_to_palo_alto.application as mod

    return mod


def register_checkpoint_to_palo_alto_routes(app):
    prefix = "/api/migration/checkpoint_to_palo_alto"

    def handle(action):
        app_mod = _app()
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError("A JSON object is required")
            if action in {"command-preview", "commands", "bundle"}:
                artifact = app_mod.verify_export_artifact(verify_envelope(payload.get("artifact")))
                if action == "command-preview":
                    return jsonify(
                        {
                            "success": True,
                            "text": artifact["command_text"],
                            "command_sha256": artifact["command_sha256"],
                        }
                    )
                if action == "commands":
                    return Response(
                        artifact["command_text"].encode("utf-8"),
                        mimetype="text/plain",
                        headers={"Content-Disposition": 'attachment; filename="palo_alto_config.set"'},
                    )
                entry = analyze_request_source(payload, "checkpoint", use_cache=True)
                if entry.source_digest != artifact["source_digest"]:
                    raise ValueError("Bundle source differs from the approved artifact")
                workbook, bundle = io.BytesIO(), io.BytesIO()
                source_reporters.get("checkpoint").export_excel(
                    entry.analysis, workbook, source_name=entry.source_name
                )
                with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr("palo_alto_config.set", artifact["command_text"].encode("utf-8"))
                    archive.writestr("source_inventory.xlsx", workbook.getvalue())
                bundle.seek(0)
                return send_file(
                    bundle,
                    mimetype="application/zip",
                    as_attachment=True,
                    download_name="migration_checkpoint_to_palo_alto.zip",
                )

            entry = analyze_request_source(payload, "checkpoint", use_cache=True)
            options = payload.get("options", {})
            if not isinstance(options, dict):
                raise ValueError("Target mapping options must be an object")
            if action == "decisions/import":
                return jsonify(
                    {
                        "success": True,
                        "options": app_mod.import_decisions(payload.get("document"), entry.source_digest),
                    }
                )
            target = None
            target_source_text = None
            target_metadata = payload.get("target_metadata")
            if payload.get("target_source") is not None or payload.get("target_source_digest") is not None:
                target = analyze_request_source(payload, "palo_alto", target=True, use_cache=True)
                _require_complete_collection(target)
                target_source_text = resolve_entry_source_text(target)
            elif target_metadata is not None:
                raise ValueError("PAN-OS target metadata requires an uploaded target configuration")
            kwargs = {
                "target": target.analysis if target else None,
                "target_source_text": target_source_text,
                "target_metadata": target_metadata,
            }
            if action == "decisions/export":
                review = cached_migration_review(entry, options, app_mod.build_review, target_entry=target, **kwargs)
                return jsonify(
                    {
                        "success": True,
                        "document": app_mod.export_decisions(entry.source_digest, review["options"].to_dict()),
                    }
                )
            if action == "build":
                approval = verify_envelope(payload.get("approval"))
                review = cached_migration_review(entry, options, app_mod.build_review, target_entry=target, **kwargs)
                artifact = app_mod.build_artifact(entry.analysis, options, entry.source_digest, approval, _prepared_review=review, **kwargs)
                return jsonify({"success": True, "artifact": artifact})
            review = cached_migration_review(entry, options, app_mod.build_review, target_entry=target, **kwargs)
            if action == "design/approve":
                draft = verify_envelope(payload.get("draft"))
                approval = app_mod.approve_design(review, draft, payload.get("selected_items"))
                return jsonify({"success": True, "approval": approval})
            return jsonify(
                {
                    "success": True,
                    "source_digest": entry.source_digest,
                    "source_scopes": app_mod.source_scopes(entry.analysis),
                    "options": {
                        k: (v if v is not None else "")
                        for k, v in review["options"].to_dict().items()
                    },
                    "draft": review["draft"],
                    "requirements": review["requirements"],
                    "report": review["report"],
                }
            )
        except (ValueError, TypeError, KeyError):
            return (
                jsonify(
                    {
                        "success": False,
                        "error": "Invalid, blocked or stale Check Point to PAN-OS request. Check domain, package, mappings, approval and dependencies.",
                    }
                ),
                400,
            )

    for action in (
        "requirements",
        "design/prepare",
        "design/approve",
        "build",
        "command-preview",
        "commands",
        "bundle",
        "decisions/import",
        "decisions/export",
    ):
        app.add_url_rule(
            f"{prefix}/{action}",
            "cp_panos_migration_" + action.replace("/", "_"),
            lambda action=action: handle(action),
            methods=["POST"],
        )
