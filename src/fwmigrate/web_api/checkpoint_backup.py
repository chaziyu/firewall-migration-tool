"""Local-only native Check Point backup intake."""

from contextlib import nullcontext
from dataclasses import replace
from urllib.parse import unquote
from pathlib import Path
from time import perf_counter

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.web_support.file_source import open_local_file_token
from fwmigrate.web_support.request_controls import offline_backup_access_allowed
from fwmigrate.web_support.request_source import _source_session_id, build_app_dependencies

_CHECKPOINT_BACKUP_SUFFIXES = (".zip", ".tgz", ".tar.gz")


def _backup_basename(value):
    if not isinstance(value, str) or not value or len(value) > 255:
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in value) or "/" in value or "\\" in value or ":" in value:
        return None
    return value if value.lower().endswith(_CHECKPOINT_BACKUP_SUFFIXES) else None


def _process_checkpoint_backup_stream(stream, source_name=None):
    from fwmigrate.application.source.intake import SourceIntakeService
    from fwmigrate.application.source.preview import SourcePreviewService
    from fwmigrate.collection.checkpoint.backup_archive import read_checkpoint_backup_bundle
    from fwmigrate.collection.snapshot import prepare_collected_bundle_data

    start = perf_counter()
    collected, bundle = read_checkpoint_backup_bundle(stream)
    if source_name:
        collected = replace(collected, source_name=source_name)
    archive_end = perf_counter()
    snapshot, validated, sanitized_bundle = prepare_collected_bundle_data(collected, bundle)
    del collected, bundle
    snapshot_end = perf_counter()
    deps = build_app_dependencies()
    entry = SourceIntakeService(deps).analyze_text(
        validated.vendor_id, validated.source_text,
        source_name=validated.source_name, collection_status=validated.status,
        evidence=snapshot, session_id=_source_session_id(), use_cache=True,
        parsed_source=sanitized_bundle,
    )
    del sanitized_bundle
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


def register_checkpoint_backup_routes(app):
    @app.post("/api/checkpoint-backup/open-local")
    def open_local_checkpoint_backup():
        if not offline_backup_access_allowed(app):
            return jsonify(success=False, error="Check Point backup reading is available only in an offline processing runtime."), 403
        consume = request.environ.get("fwmigrate.consume_local_file")
        if not request.environ.get("fwmigrate.authenticated_desktop") or not callable(consume):
            return jsonify(success=False, error="Native Check Point file selection is unavailable."), 403
        from fwmigrate.collection.checkpoint.backup_archive import MAX_ARCHIVE_BYTES

        data = request.get_json(silent=True)
        token = data.get("file_token") if isinstance(data, dict) else None
        limit = min(MAX_ARCHIVE_BYTES, int(app.config["MAX_SOURCE_BYTES"]))
        try:
            with open_local_file_token(
                token,
                consume,
                max_bytes=limit,
                allowed_suffixes=_CHECKPOINT_BACKUP_SUFFIXES,
            ) as (path, stream):
                return _process_checkpoint_backup_stream(stream, _backup_basename(path.name))
        except PermissionError:
            return jsonify(success=False, error="Native Check Point file selection is unavailable."), 403
        except CollectionError as exc:
            return jsonify(success=False, error=str(exc)), 400
        except HTTPException:
            raise
        except ValueError:
            return jsonify(success=False, error="Check Point backup evidence exceeds limits or is invalid."), 400
        except Exception:
            return jsonify(success=False, error="Check Point backup processing failed."), 500

    @app.post("/api/checkpoint-backup/upload")
    def upload_checkpoint_backup():
        if not offline_backup_access_allowed(app):
            return jsonify(success=False, error="Check Point backup reading is available only in an offline processing runtime."), 403
        from fwmigrate.collection.checkpoint.backup_archive import MAX_ARCHIVE_BYTES

        mounted = request.environ.get("fwmigrate.browser_mount") if app.config.get("BROWSER_RUNTIME") else None
        if not mounted and request.mimetype != "application/octet-stream":
            return jsonify(success=False, error="A binary Check Point ZIP or TGZ upload is required."), 415
        size = Path(mounted).stat().st_size if mounted else request.content_length
        limit = min(MAX_ARCHIVE_BYTES, int(app.config["MAX_SOURCE_BYTES"]))
        if size is None or not 0 < size <= limit:
            return jsonify(success=False, error="Check Point backup exceeds the upload limit or has no length."), 413
        encoded_name = request.headers.get("X-Source-Filename")
        try:
            name = _backup_basename(unquote(encoded_name, errors="strict")) if encoded_name else None
        except UnicodeError:
            name = None
        if encoded_name and not name:
            return jsonify(success=False, error="Invalid backup filename."), 400
        try:
            with open(mounted, 'rb') if mounted else nullcontext(request.stream) as stream:
                return _process_checkpoint_backup_stream(stream, name)
        except CollectionError as exc:
            return jsonify(success=False, error=str(exc)), 400
        except HTTPException:
            raise
        except ValueError:
            return jsonify(success=False, error="Check Point backup evidence exceeds limits or is invalid."), 400
        except Exception:
            return jsonify(success=False, error="Check Point backup processing failed."), 500
