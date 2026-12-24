"""Transport for reviewed PAN-OS to Check Point offline artifacts."""

from functools import lru_cache
import io
import json
import zipfile

from flask import Response, jsonify, request, send_file

from fwmigrate.collection.snapshot import parse_snapshot
from fwmigrate.source_reporting import source_reporters
from fwmigrate.web_support.artifact_signing import verify_envelope
from fwmigrate.web_support.request_source import analyze_request_source, _require_complete_collection


@lru_cache(maxsize=1)
def _app():
    import fwmigrate.conversion.palo_alto_to_checkpoint.application as mod

    return mod


def register_palo_alto_to_checkpoint_routes(app):
    prefix = "/api/migration/palo_alto_to_checkpoint"
    file_names = {
        "management-operations": ("management-operations", "application/json"),
        "gaia-config": ("gaia-config", "text/plain"),
        "bindings": ("bindings", "application/json"),
        "management-commands": ("management-commands", "text/plain"),
    }

    def _file_spec(app_mod, action):
        mapping = {
            "management-operations": (app_mod.MANAGEMENT_FILE, "application/json"),
            "gaia-config": (app_mod.GAIA_FILE, "text/plain"),
            "bindings": (app_mod.BINDINGS_FILE, "application/json"),
            "management-commands": (app_mod.COMMANDS_FILE, "text/plain"),
        }
        return mapping[action]

    def source_entry(payload):
        entry = analyze_request_source(payload, "palo_alto")
        _require_complete_collection(entry)
        return entry

    def target_evidence(payload):
        if payload.get("target_source") is None and not request.files.get("target_file"):
            if payload.get("target_metadata") is not None:
                raise ValueError("Target metadata requires a destination snapshot")
            return {}
        entry = analyze_request_source(payload, "checkpoint", target=True)
        _require_complete_collection(entry)
        text = entry.evidence.get("source_text") if isinstance(entry.evidence, dict) else None
        if not isinstance(text, str):
            text = parse_snapshot(json.dumps(entry.evidence).encode("utf-8")).source_text
        return {"target": entry.analysis, "target_source_text": text,
                "target_metadata": payload.get("target_metadata")}

    def approved_artifact(app_mod, payload, entry):
        artifact = app_mod.verify_export_artifact(verify_envelope(payload.get("artifact")))
        if artifact.get("source_digest") != entry.source_digest:
            raise ValueError("Check Point artifact belongs to a different source")
        return artifact

    def client_options(review):
        return {key: value if value is not None else "" for key, value in review["options"].to_dict().items()}

    def handle(action):
        app_mod = _app()
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError("A JSON object is required")
            if action in {"artifact-preview", "management-operations", "management-commands", "gaia-config", "bindings", "bundle"}:
                entry = source_entry(payload)
                artifact = approved_artifact(app_mod, payload, entry)
                if action == "artifact-preview":
                    return jsonify({"success": True,
                                    "files": {name: {"text": row["content"],
                                                     "sha256": row["sha256"],
                                                     "byte_count": row["byte_count"]}
                                               for name, row in artifact["files"].items()},
                                    "report": artifact["report"]})
                if action in file_names:
                    name, mimetype = _file_spec(app_mod, action)
                    raw = artifact["files"][name]["content"].encode("utf-8")
                    return Response(raw, mimetype=mimetype,
                                    headers={"Content-Disposition": f'attachment; filename="{name}"'})
                import yaml

                bundle = io.BytesIO()
                with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
                    for name in artifact["files"]:
                        archive.writestr(name, artifact["files"][name]["content"].encode("utf-8"))
                    archive.writestr("migration_report.json",
                                     json.dumps(artifact["report"], ensure_ascii=False,
                                                sort_keys=True, indent=2) + "\n")
                    archive.writestr("migration_decisions.json", json.dumps(
                        app_mod.export_decisions(artifact["source_digest"], artifact["options"]),
                        ensure_ascii=False, sort_keys=True, indent=2) + "\n")
                    archive.writestr("target_mapping.yaml", yaml.safe_dump(artifact["options"], sort_keys=True))
                    workbook = io.BytesIO()
                    source_reporters.get("palo_alto").export_excel(entry.analysis, workbook, source_name=entry.source_name)
                    archive.writestr("source_inventory.xlsx", workbook.getvalue())
                bundle.seek(0)
                return send_file(bundle, mimetype="application/zip", as_attachment=True,
                                 download_name="migration_palo_alto_to_checkpoint.zip")

            entry = source_entry(payload)
            if action == "decisions/import":
                return jsonify({"success": True,
                                "options": app_mod.import_decisions(payload.get("document"), entry.source_digest)})
            options = payload.get("options", {})
            if not isinstance(options, dict):
                raise ValueError("Check Point target mapping options must be an object")
            if action == "decisions/export":
                return jsonify({"success": True,
                                "document": app_mod.export_decisions(entry.source_digest, options)})
            destination = target_evidence(payload)
            review = app_mod.build_review(entry.analysis, options, entry.source_digest, **destination)
            if action == "requirements":
                return jsonify({"success": True, "source_digest": entry.source_digest,
                                "options": client_options(review),
                                "source_scopes": app_mod.source_scopes(entry.analysis.config),
                                "requirements": review["requirements"], "report": review["report"]})
            if action == "design/prepare":
                return jsonify({"success": True, "source_digest": entry.source_digest,
                                "source_scopes": app_mod.source_scopes(entry.analysis.config),
                                "options": client_options(review),
                                "draft": review["draft"],
                                "requirements": review["requirements"], "report": review["report"]})
            if action == "design/approve":
                draft = verify_envelope(payload.get("draft"))
                approval = app_mod.approve_design(review, draft, payload.get("selected_items"))
                return jsonify({"success": True,
                                "approval": approval})
            if action == "build":
                approval = verify_envelope(payload.get("approval"))
                artifact = app_mod.build_artifact(entry.analysis, options, entry.source_digest, approval, **destination)
                return jsonify({"success": True,
                                "artifact": artifact})
            raise ValueError("Unsupported Check Point migration action")
        except (ValueError, TypeError, KeyError):
            return jsonify({"success": False,
                            "error": "Invalid, blocked or stale PAN-OS to Check Point request. Check source scope, target mapping, approval, and dependencies."}), 400

    actions = ("requirements", "design/prepare", "design/approve", "build",
               "artifact-preview", "management-operations", "management-commands", "gaia-config", "bindings",
               "bundle", "decisions/import", "decisions/export")
    for action in actions:
        app.add_url_rule(f"{prefix}/{action}", "pan_checkpoint_migration_" + action.replace("/", "_"),
                         lambda action=action: handle(action), methods=["POST"])
