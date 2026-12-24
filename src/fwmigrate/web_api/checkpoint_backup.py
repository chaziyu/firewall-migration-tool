"""Local-only native Check Point backup intake."""

from time import perf_counter

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.application.source.preview import SourcePreviewService
from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.snapshot import prepare_collected_snapshot
from fwmigrate.web_support.request_controls import offline_backup_access_allowed
from fwmigrate.web_support.request_source import _source_session_id, build_app_dependencies


def register_checkpoint_backup_routes(app):
    @app.post("/api/checkpoint-backup/upload")
    def upload_checkpoint_backup():
        if not offline_backup_access_allowed(app):
            return jsonify(success=False, error="Check Point backup reading is available only in an offline processing runtime."), 403
        from fwmigrate.collection.checkpoint.backup_archive import MAX_ARCHIVE_BYTES, read_checkpoint_backup

        from contextlib import nullcontext
        from pathlib import Path

        mounted = request.environ.get("fwmigrate.browser_mount") if app.config.get("BROWSER_RUNTIME") else None
        if not mounted and request.mimetype != "application/octet-stream":
            return jsonify(success=False, error="A binary Check Point ZIP or TGZ upload is required."), 415
        size = Path(mounted).stat().st_size if mounted else request.content_length
        limit = min(MAX_ARCHIVE_BYTES, int(app.config["MAX_SOURCE_BYTES"]))
        if size is None or not 0 < size <= limit:
            return jsonify(success=False, error="Check Point backup exceeds the upload limit or has no length."), 413
        try:
            start = perf_counter()
            with open(mounted, 'rb') if mounted else nullcontext(request.stream) as stream:
                collected = read_checkpoint_backup(stream)
            archive_end = perf_counter()
            snapshot, validated = prepare_collected_snapshot(collected)
            del collected
            snapshot_end = perf_counter()
            deps = build_app_dependencies()
            entry = SourceIntakeService(deps).analyze_text(
                validated.vendor_id, validated.source_text,
                source_name=validated.source_name, collection_status=validated.status,
                evidence=snapshot, session_id=_source_session_id(), use_cache=True,
            )
            analysis_end = perf_counter()
            response = jsonify(SourcePreviewService(deps).build_preview(entry, defer_details=True))
            end = perf_counter()
            # Standard local DevTools timing, without archive names, paths or payloads.
            response.headers["Server-Timing"] = ", ".join(
                f"{name};dur={(finish - begin) * 1000:.2f}"
                for name, begin, finish in (
                    ("archive", start, archive_end),
                    ("snapshot", archive_end, snapshot_end),
                    ("analysis", snapshot_end, analysis_end),
                    ("preview", analysis_end, end),
                    ("total", start, end),
                )
            )
            return response
        except CollectionError as exc:
            return jsonify(success=False, error=str(exc)), 400
        except HTTPException:
            raise
        except ValueError:
            return jsonify(success=False, error="Check Point backup evidence exceeds limits or is invalid."), 400
        except Exception:
            return jsonify(success=False, error="Check Point backup processing failed."), 500
