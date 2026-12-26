"""Transport for reviewed Cisco ASA to Palo Alto PAN-OS 11.1 `.set` exports; no device execution."""

from __future__ import annotations

import io
import zipfile

from flask import Response, jsonify, request, send_file

from fwmigrate.source_reporting import source_reporters
from fwmigrate.web_support.request_source import _require_complete_collection, analyze_request_source, cached_migration_review


def register_cisco_asa_to_palo_alto_routes(app):
    prefix = "/api/migration/cisco_asa_to_palo_alto"

    def handle(action):
        from fwmigrate.conversion.cisco_asa_to_palo_alto.application import (
            build_bundle_files,
            build_review,
            run_migration_pipeline,
        )

        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError("A JSON object is required")
            entry = analyze_request_source(payload, "cisco_asa", use_cache=True)
            _require_complete_collection(entry)
            options = payload.get("options", {})
            if not isinstance(options, dict):
                raise ValueError("Target mapping options must be an object")

            target = None
            t_entry = None
            target_digest = None
            if payload.get("target_source") is not None or payload.get("target_source_digest") is not None:
                t_entry = analyze_request_source(payload, "palo_alto", target=True, use_cache=True)
                _require_complete_collection(t_entry)
                target = t_entry.analysis
                target_digest = t_entry.source_digest

            def build_candidate(analysis, requested_options, source_digest, **destination):
                return {"result": run_migration_pipeline(analysis, requested_options, **destination)}

            result = cached_migration_review(
                entry, options, build_candidate, target_entry=t_entry,
                target=target, target_digest=target_digest,
            )["result"]
            if action == "review":
                review = build_review(entry.analysis, options, entry.source_digest, target=target,
                                      target_digest=target_digest, _prepared_result=result)
                return jsonify({"success": True, **review})
            if action == "command-preview":
                return jsonify(
                    {
                        "success": True,
                        "candidate_text": result.candidate_text,
                        "candidate_sha256": result.candidate_sha256,
                        "deployable_text": result.deployable_text,
                        "deployable_sha256": result.deployable_sha256,
                        "deployment_ready": result.plan.deployment_ready,
                    }
                )
            if action == "commands":
                text = result.deployable_text if result.deployable_text is not None else result.candidate_text
                fname = "deployable_config.set" if result.deployable_text is not None else "candidate_config.set"
                return Response(
                    text.encode("utf-8"),
                    mimetype="text/plain",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'},
                )
            if action == "bundle":
                files = build_bundle_files(result, source_digest=entry.source_digest)
                workbook, bundle = io.BytesIO(), io.BytesIO()
                source_reporters.get("cisco_asa").export_excel(entry.analysis, workbook, source_name=entry.source_name)
                with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
                    for fname, content in files.items():
                        archive.writestr(fname, content)
                    archive.writestr("source_inventory.xlsx", workbook.getvalue())
                bundle.seek(0)
                return send_file(
                    bundle,
                    mimetype="application/zip",
                    as_attachment=True,
                    download_name="migration_cisco_asa_to_palo_alto.zip",
                )
            raise ValueError(f"Unsupported action '{action}'")
        except (ValueError, TypeError, KeyError) as exc:
            return jsonify({"success": False, "error": str(exc) or "Invalid Cisco ASA to Palo Alto migration request."}), 400

    for action in ("review", "command-preview", "commands", "bundle"):
        app.add_url_rule(
            f"{prefix}/{action}",
            f"asa_pan_migration_{action.replace('-', '_')}",
            lambda action=action: handle(action),
            methods=["POST"],
        )
