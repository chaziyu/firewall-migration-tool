"""Local-only native Check Point backup intake."""

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.application.source.preview import SourcePreviewService
from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.snapshot import make_snapshot
from fwmigrate.web_support.request_controls import live_device_access_allowed
from fwmigrate.web_support.request_source import _source_session_id, build_app_dependencies


def register_checkpoint_backup_routes(app):
    @app.post("/api/checkpoint-backup/upload")
    def upload_checkpoint_backup():
        if not live_device_access_allowed(app):
            return jsonify(success=False, error="Check Point backup reading is available only in Local / Desktop mode."), 403
        from fwmigrate.collection.checkpoint.backup_archive import MAX_ARCHIVE_BYTES, read_checkpoint_backup

        if request.mimetype != "application/octet-stream":
            return jsonify(success=False, error="A binary Check Point ZIP or TGZ upload is required."), 415
        size = request.content_length
        limit = min(MAX_ARCHIVE_BYTES, int(app.config["MAX_SOURCE_BYTES"]))
        if size is None or not 0 < size <= limit:
            return jsonify(success=False, error="Check Point backup exceeds the upload limit or has no length."), 413
        try:
            snapshot = make_snapshot(read_checkpoint_backup(request.stream))
            deps = build_app_dependencies()
            entry = SourceIntakeService(deps).analyze(SourceInput(
                vendor="checkpoint", evidence=snapshot, session_id=_source_session_id(), use_cache=True,
            ))
            return jsonify(SourcePreviewService(deps).build_preview(entry, defer_details=True))
        except CollectionError as exc:
            return jsonify(success=False, error=str(exc)), 400
        except HTTPException:
            raise
        except ValueError:
            return jsonify(success=False, error="Check Point backup evidence exceeds limits or is invalid."), 400
        except Exception:
            return jsonify(success=False, error="Check Point backup processing failed."), 500
