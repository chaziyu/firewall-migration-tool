"""Hand generated exports to the authenticated desktop or the HTTP response."""

import io

from flask import current_app, jsonify, request, send_file

from fwmigrate.application.contracts import ArtifactResult
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBusyError,
    artifact_file_for_app,
)


def artifact_response(artifact: ArtifactResult):
    register = request.environ.get("fwmigrate.register_artifact")
    content = artifact.content
    if register is None:
        stream = io.BytesIO(content) if isinstance(content, bytes) else content
        try:
            return send_file(stream, mimetype=artifact.mimetype, as_attachment=True,
                             download_name=artifact.filename)
        except BaseException:
            stream.close()
            raise

    # TSF produces bytes. Workbook and ZIP writers already own a bounded spool.
    try:
        stream = artifact_file_for_app(current_app) if isinstance(content, bytes) else content
        try:
            if isinstance(content, bytes):
                stream.write(content)
            token, size = register(stream)
        except BaseException:
            stream.close()
            raise
    except ArtifactSizeLimitError:
        return jsonify(success=False, error_code="resource_limit",
                       error="Export exceeds the artifact size limit"), 413
    except (ArtifactStorageBusyError, ValueError):
        return jsonify(success=False, error_code="resource_busy",
                       error="Desktop export unavailable or busy"), 429

    response = jsonify(token=token, size=size, filename=artifact.filename, mimetype=artifact.mimetype)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Desktop-Transfer"] = "1"
    return response
