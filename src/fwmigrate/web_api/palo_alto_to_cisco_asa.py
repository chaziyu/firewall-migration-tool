"""Transport for signed offline PAN-OS to Cisco ASA exports."""

from functools import lru_cache
import io
import json
import zipfile

from flask import Response, jsonify, request, send_file

from fwmigrate.source_reporting import source_reporters
from fwmigrate.web_support.artifact_signing import verify_envelope
from fwmigrate.web_support.request_source import analyze_request_source, _require_complete_collection


@lru_cache(maxsize=1)
def _app():
    import fwmigrate.conversion.palo_alto_to_cisco_asa.application as mod

    return mod


def register_palo_alto_to_cisco_asa_routes(app):
    prefix = "/api/migration/palo_alto_to_cisco_asa"

    def handle(action):
        app_mod = _app()
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError("A JSON object is required")
            if action in {"command-preview", "commands", "bundle"}:
                artifact = app_mod.verify_export_artifact(verify_envelope(payload.get("artifact")))
                if action == "command-preview":
                    return jsonify({"success": True, "text": artifact["command_text"], "command_sha256": artifact["command_sha256"]})
                if action == "commands":
                    return Response(artifact["command_text"].encode("utf-8"), mimetype="text/plain",
                                    headers={"Content-Disposition": 'attachment; filename="asa_config.cfg"'})
                entry = analyze_request_source(payload, "palo_alto")
                _require_complete_collection(entry)
                if entry.source_digest != artifact["source_digest"]:
                    raise ValueError("Bundle source differs from the approved artifact")
                import yaml

                workbook, bundle = io.BytesIO(), io.BytesIO()
                source_reporters.get("palo_alto").export_excel(entry.analysis, workbook, source_name=entry.source_name)
                with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr("asa_config.cfg", artifact["command_text"].encode("utf-8"))
                    archive.writestr("migration_report.json", json.dumps(artifact["report"], indent=2))
                    archive.writestr("migration_decisions.json", json.dumps(app_mod.export_decisions(artifact["source_digest"], artifact["options"]), indent=2))
                    archive.writestr("target_mapping.yaml", yaml.safe_dump(artifact["options"], sort_keys=True))
                    archive.writestr("source_inventory.xlsx", workbook.getvalue())
                bundle.seek(0)
                return send_file(bundle, mimetype="application/zip", as_attachment=True,
                                 download_name="migration_palo_alto_to_cisco_asa.zip")

            entry = analyze_request_source(payload, "palo_alto")
            _require_complete_collection(entry)
            options = payload.get("options", {})
            if not isinstance(options, dict):
                raise ValueError("Target mapping options must be an object")
            if action == "decisions/import":
                return jsonify({"success": True, "options": app_mod.import_decisions(payload.get("document"), entry.source_digest)})
            target = None
            target_source_text = None
            target_metadata = payload.get("target_metadata")
            if payload.get("target_source") is not None:
                target = analyze_request_source(payload, "cisco_asa", target=True)
                _require_complete_collection(target)
                target_source_text = target.evidence["source_text"]
            elif target_metadata is not None:
                raise ValueError("ASA target metadata requires an uploaded target configuration")
            kwargs = {"target": target.analysis if target else None,
                      "target_source_text": target_source_text, "target_metadata": target_metadata}
            if action == "decisions/export":
                review = app_mod.build_review(entry.analysis, options, entry.source_digest, **kwargs)
                return jsonify({"success": True, "document": app_mod.export_decisions(entry.source_digest, review["options"])})
            if action == "build":
                approval = verify_envelope(payload.get("approval"))
                artifact = app_mod.build_artifact(entry.analysis, options, entry.source_digest, approval, **kwargs)
                return jsonify({"success": True, "artifact": artifact})
            review = app_mod.build_review(entry.analysis, options, entry.source_digest, **kwargs)
            if action == "design/approve":
                draft = verify_envelope(payload.get("draft"))
                approval = app_mod.approve_design(review, draft, payload.get("selected_items"))
                return jsonify({"success": True, "approval": approval})
            review.pop("target_evidence", None)
            return jsonify({"success": True, "source_digest": entry.source_digest, **review})
        except (ValueError, TypeError, KeyError):
            return jsonify({"success": False, "error": "Invalid, blocked or stale PAN-OS to ASA request. Check source scope, target mappings, approval and dependencies."}), 400

    for action in ("requirements", "design/prepare", "design/approve", "build", "command-preview", "commands",
                   "bundle", "decisions/import", "decisions/export"):
        app.add_url_rule(prefix + "/" + action, "panos_asa_migration_" + action.replace("/", "_"),
                         lambda action=action: handle(action), methods=["POST"])
