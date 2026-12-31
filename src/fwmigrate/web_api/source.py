"""HTTP endpoints for source reporting, collection, snapshots, and Excel export."""

from __future__ import annotations

import logging
from time import perf_counter

from flask import current_app, jsonify, request
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from fwmigrate.application.collection.collect import CollectionService
from fwmigrate.application.collection.connection import CollectionConnectionService
from fwmigrate.application.collection.snapshot import SnapshotImportService
from fwmigrate.application.contracts import CollectionRequest
from fwmigrate.application.errors import ExternalServiceError, SourceLimitError
from fwmigrate.application.source.intake import VendorAutoDetectError, detect_source_vendor
from fwmigrate.collection import source_collectors
from fwmigrate.collection.snapshot import MAX_BYTES
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBusyError,
    artifact_file_for_app,
)
from fwmigrate.source_reporting import (
    ExcelExportProfile,
    ExcelExportUnavailableError,
    SourceReportMetrics,
    source_reporters,
)
from fwmigrate.source_reporting.options import ExcelReportLimitError
from fwmigrate.web_support.public_errors import safe_validation_message
from fwmigrate.web_support.reporting import ConfigurationDecodeError, SourceSizeError, _parse_bool
from fwmigrate.web_support.downloads import artifact_response
from fwmigrate.web_support.request_controls import limit_export_response, live_device_access_allowed, offline_backup_access_allowed
from fwmigrate.web_support.request_source import (
    SourceCacheExpiredError,
    _source_session_id,
    analyze_request_source,
    build_app_dependencies,
)

_LOGGER = logging.getLogger(__name__)


def _peek_upload_sample(uploaded, limit: int = 16384) -> str:
    stream = getattr(uploaded, "stream", None)
    if stream is None or not hasattr(stream, "read"):
        return ""
    pos = stream.tell() if hasattr(stream, "tell") else 0
    try:
        raw = stream.read(limit)
        if isinstance(raw, (bytes, bytearray)):
            return raw.decode("utf-8", errors="replace")
        if isinstance(raw, str):
            return raw
        return ""
    finally:
        if hasattr(stream, "seek"):
            stream.seek(pos)


def register_source_routes(app, collector_registry=None) -> None:
    def collectors():
        return collector_registry or app.config.get("SOURCE_COLLECTOR_REGISTRY") or source_collectors

    def _deps(*, use_cache: bool = True):
        return build_app_dependencies(collector_registry=collectors(), use_cache=use_cache)

    @app.errorhandler(RequestEntityTooLarge)
    def oversized_request(_error):
        return jsonify({"success": False, "error": "Source or snapshot exceeds the upload size limit."}), 413

    @app.errorhandler(SourceSizeError)
    def oversized_source(_error):
        return oversized_request(_error)

    def live_collection_allowed() -> bool:
        return live_device_access_allowed(app)

    @app.route("/api/capabilities", methods=["GET"])
    def capabilities():
        from fwmigrate.collection.source_limits import (
            DEFAULT_CONFIG_MIB,
            DEFAULT_TSF_EXTRACT_BYTES,
            DEFAULT_TSF_FILE_BYTES,
            DEFAULT_TSF_MIB,
            FMC_ARCHIVE_BYTES,
            checkpoint_intake_bytes,
        )
        return jsonify({
            "live_device_access": live_device_access_allowed(app),
            "acceleration_target": "wasm" if app.config.get("BROWSER_RUNTIME") else "native",
            "storage_mode": app.config.get("STORAGE_MODE", "filesystem"),
            "acceleration": __import__("fwmigrate.native_runtime", fromlist=["native_status"]).native_status(),
            "fmc_backup_enabled": offline_backup_access_allowed(app),
            "checkpoint_backup_enabled": offline_backup_access_allowed(app),
            "checkpoint_backup_max_bytes": checkpoint_intake_bytes(app.config["MAX_SOURCE_BYTES"]),
            "fmc_backup_max_bytes": FMC_ARCHIVE_BYTES,
            "tsf_enabled": True,
            "tsf_export_formats": app.config.get("TSF_EXPORT_FORMATS", ["text", "excel", "word", "pdf"]),
            "tsf_extract_max_bytes": int(app.config.get("TSF_MAX_EXTRACT_BYTES", DEFAULT_TSF_EXTRACT_BYTES)),
            "tsf_file_max_bytes": int(app.config.get("TSF_MAX_SINGLE_FILE_BYTES", DEFAULT_TSF_FILE_BYTES)),
            "tsf_max_zip_mb": int(app.config.get("TSF_MAX_ZIP_MB", DEFAULT_TSF_MIB)),
            "max_upload_mb": int(
                app.config.get("MAX_UPLOAD_MB", DEFAULT_CONFIG_MIB if app.config.get("WEB_MODE") == "local" else 50)
            ),
        })

    @app.route("/api/vendors", methods=["GET"])
    def list_vendors():
        """Return registered source-reporting vendors."""
        active_collectors = collectors()
        registered_collectors = {collector.vendor_id: collector for collector in active_collectors.list()}
        sources = [
            {
                "vendor_id": reporter.vendor_id,
                "display_name": getattr(reporter, "display_name", reporter.vendor_id),
                "file_extensions": list(reporter.supported_extensions),
                "max_source_bytes": int(app.config.get("MAX_SOURCE_BYTES", MAX_BYTES)),
                "max_snapshot_bytes": MAX_BYTES,
                "web_report": True,
                "live_collection": (
                    live_collection_allowed()
                    and reporter.vendor_id in registered_collectors
                ),
                "collection": (
                    {
                        "method": registered_collectors[reporter.vendor_id].method,
                        "connection_fields": registered_collectors[reporter.vendor_id].fields,
                    }
                    if reporter.vendor_id in registered_collectors
                    else None
                ),
            }
            for reporter in source_reporters.list()
        ]
        return jsonify({"success": True, "sources": sources})

    @app.route("/api/preview", methods=["POST"])
    def preview_migration():
        """Read a source configuration and return a cheap, source-only preview."""
        try:
            source_vendor = request.form.get("source_vendor", "fortigate")
            if "file" not in request.files or request.files["file"].filename == "":
                return jsonify({"success": False, "error": "A configuration file is required"}), 400

            if source_vendor.strip().lower() == "auto":
                uploaded = request.files["file"]
                source_vendor = detect_source_vendor(_peek_upload_sample(uploaded), uploaded.filename)

            metrics = SourceReportMetrics() if _parse_bool(request.form.get("collect_metrics")) else None
            started = perf_counter()
            reporter = source_reporters.get(source_vendor)
            source_vendor = reporter.vendor_id
            entry = analyze_request_source({}, source_vendor, metrics=metrics, use_cache=True)
            defer_details = _parse_bool(request.form.get("defer_details"))
            from fwmigrate.application.source.preview import SourcePreviewService

            response = SourcePreviewService(_deps()).build_preview(
                entry,
                defer_details=defer_details,
                metrics=metrics,
            )
            if metrics is not None:
                metrics.total_duration_ms = (perf_counter() - started) * 1000
                metrics.add("preview_total", metrics.total_duration_ms)
                response["diagnostics"] = {"metrics": metrics.as_dict()}
                ser_started = perf_counter()
                http_response = current_app.json.response(response)
                ser_ms = (perf_counter() - ser_started) * 1000
                http_response.headers["Server-Timing"] = (
                    f"preview_total;dur={metrics.total_duration_ms:.2f}, serialization;dur={ser_ms:.2f}"
                )
                return http_response
            return jsonify(response)
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8.", "stage": "decode"}), 400
        except VendorAutoDetectError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        except KeyError:
            return jsonify({"success": False, "error": "Unsupported source vendor"}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError:
            return jsonify({"success": False, "error": "Invalid source configuration"}), 400
        except HTTPException:
            raise
        except Exception:
            return jsonify({"success": False, "error": "Source preview failed"}), 500

    @app.route("/api/preview/section", methods=["POST"])
    def preview_section():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Preview section request must be an object"}), 400
        vendor, section = payload.get("source_vendor"), payload.get("section")
        identity_id = payload.get("identity_object_id")
        relationship_id = payload.get("relationship_object_id")
        if relationship_id is not None:
            from fwmigrate.source_reporting.policy_relationships import supported_relationship_section
            if (identity_id is not None or not supported_relationship_section(vendor, section)
                    or not isinstance(relationship_id, str) or len(relationship_id) != 64
                    or any(ch not in "0123456789abcdef" for ch in relationship_id)):
                return jsonify({"error": "Unsupported relationship request"}), 400
            if payload.get("prefetch") is True:
                return jsonify({"error": "Speculative loading is no longer supported"}), 409
            try:
                from fwmigrate.application.source.preview import SourcePreviewService

                entry = analyze_request_source(payload, vendor, use_cache=True)
                return jsonify(SourcePreviewService(_deps()).policy_relationships(entry, section, relationship_id))
            except (SourceSizeError, SourceCacheExpiredError):
                raise
            except (ConfigurationDecodeError, ValueError):
                return jsonify({"error": "Invalid or ambiguous relationship owner"}), 400
        from fwmigrate.application.source.preview import SourcePreviewService, is_supported_preview_section

        identity_request = (vendor in ("fortigate", "palo_alto") and isinstance(section, str)
                            and isinstance(identity_id, str) and len(identity_id) == 41 and identity_id.startswith("identity-"))
        if (identity_id is not None and not identity_request) or (identity_id is None and not is_supported_preview_section(vendor, section)):
            return jsonify({"error": "Unsupported preview section"}), 400
        if payload.get("prefetch") is True:
            return jsonify({"error": "Speculative loading is no longer supported"}), 409
        try:
            entry = analyze_request_source(payload, vendor, use_cache=True)
            service = SourcePreviewService(_deps())
            if identity_request:
                return jsonify(service.identity_references(entry, section, identity_id))
            if 'page' in payload:
                return jsonify(service.build_section_page(entry, section, payload['page']))
            return jsonify(service.build_section(entry, section))
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except (ConfigurationDecodeError, ValueError):
            return jsonify({"error": "Invalid source configuration"}), 400

    @app.route("/api/source-objects/analysis", methods=["POST"])
    def analyze_source_objects():
        """Run bounded address analysis for selected objects and compatible API clients."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Object analysis request must be an object"}), 400
        vendor = payload.get("source_vendor")
        analysis_type = payload.get("analysis_type")
        if vendor not in ("fortigate", "palo_alto", "checkpoint"):
            return jsonify({"error": "Object analysis supports FortiGate, Palo Alto and Check Point sources"}), 400
        if analysis_type not in ("duplicates", "overlaps", "usage", "migration_readiness"):
            return jsonify({"error": "Unsupported object analysis"}), 400
        if any(type(payload.get(key, 0)) is not int for key in ("limit", "offset", "reference_offset")):
            return jsonify({"error": "Invalid analysis pagination"}), 400
        if any(not isinstance(payload.get(key, ""), str) for key in (
            "scope", "family", "filter", "sort", "search", "focus", "parent", "export",
        )):
            return jsonify({"error": "Invalid analysis filters"}), 400
        try:
            from fwmigrate.application.source.analysis import SourceAnalysisService

            entry = analyze_request_source(payload, vendor, use_cache=True)
            result = SourceAnalysisService(_deps()).analyze_objects(
                entry,
                analysis_type,
                offset=payload.get("offset", 0),
                limit=payload.get("limit", 50),
                options=payload,
            )
            if "content" in result:
                return current_app.response_class(result["content"], mimetype=result["mime"])
            return jsonify(result)
        except OverflowError:
            return jsonify({"error": "Narrow the filters to export at most 1,048,575 results."}), 400
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except (ConfigurationDecodeError, ValueError):
            return jsonify({"error": "Invalid source configuration"}), 400
        except HTTPException:
            raise
        except Exception:
            return jsonify({"error": "Object analysis failed"}), 500

    @app.route("/api/lifecycle", methods=["GET"])
    def evaluate_lifecycle():
        """Evaluate live hardware/firmware lifecycle status for FortiGate or PAN-OS."""
        vendor = (request.args.get("vendor") or "").strip().lower()
        exact_param = request.args.get("exact")
        is_exact = True if exact_param is None else _parse_bool(exact_param)
        try:
            from fwmigrate.application.source.analysis import SourceAnalysisService

            return jsonify(
                SourceAnalysisService(_deps()).evaluate_lifecycle(
                    vendor,
                    model=request.args.get("model") or "",
                    firmware=request.args.get("firmware") or "",
                    version=request.args.get("version") or "",
                    is_exact=is_exact,
                )
            )
        except ValueError:
            return jsonify({"success": False, "error": "Unsupported lifecycle vendor"}), 400

    def _collection_request() -> CollectionRequest:
        if not live_collection_allowed():
            raise PermissionError("Remote live collection is disabled on this server.")
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            raise ValueError("Collection request must be a JSON object.")
        return CollectionRequest(vendor=payload.get("vendor"), params=payload.get("connection") or {})

    @app.route("/api/collection/test", methods=["POST"])
    def test_collection_connection():
        try:
            req = _collection_request()
            return jsonify(CollectionConnectionService(_deps()).test_connection(req))
        except PermissionError:
            _LOGGER.warning("Collection test denied by policy.")
            return jsonify({"success": False, "error": "Remote live collection is disabled on this server."}), 403
        except SourceSizeError:
            raise
        except ValueError:
            _LOGGER.info("Invalid collection test request.")
            return jsonify({"success": False, "error": "Invalid collection request."}), 400
        except ExternalServiceError as exc:
            return jsonify({"success": False, "error": str(exc)}), 502
        except HTTPException:
            raise

    @app.route("/api/collection/discover", methods=["POST"])
    def discover_collection_targets():
        try:
            req = _collection_request()
            return jsonify(CollectionConnectionService(_deps()).discover_targets(req))
        except PermissionError:
            _LOGGER.warning("Collection discovery denied by policy.")
            return jsonify({"success": False, "error": "Remote live collection is disabled on this server."}), 403
        except SourceSizeError:
            raise
        except ValueError as exc:
            _LOGGER.info("Invalid collection discovery request.")
            msg = str(exc) if "Target discovery is not supported" in str(exc) else "Invalid collection request."
            return jsonify({"success": False, "error": msg}), 400
        except ExternalServiceError as exc:
            return jsonify({"success": False, "error": str(exc)}), 502
        except HTTPException:
            raise

    @app.route("/api/collection/collect", methods=["POST"])
    def collect_configuration():
        try:
            req = _collection_request()
            return jsonify(CollectionService(_deps()).collect(req, session_id=_source_session_id()))
        except PermissionError:
            _LOGGER.warning("Collection request denied by policy")
            return jsonify({"success": False, "error": "Remote live collection is disabled on this server."}), 403
        except SourceSizeError:
            raise
        except ValueError:
            return jsonify({"success": False, "error": "Invalid collection request."}), 400
        except ExternalServiceError as exc:
            return jsonify({"success": False, "error": str(exc)}), 502
        except HTTPException:
            raise

    @app.route("/api/collection/snapshot/import", methods=["POST"])
    def import_collection_snapshot():
        try:
            uploaded = request.files.get("file")
            raw = uploaded.read(MAX_BYTES + 1) if uploaded else request.stream.read(MAX_BYTES + 1)
            return jsonify(SnapshotImportService(_deps()).import_snapshot(raw, session_id=_source_session_id()))
        except SourceLimitError as exc:
            raise SourceSizeError(str(exc)) from exc
        except SourceSizeError:
            raise
        except ValueError:
            return jsonify({"success": False, "error": "Invalid or unsupported collection snapshot."}), 400
        except HTTPException:
            raise
        except Exception:
            return jsonify({"success": False, "error": "Snapshot import failed."}), 400

    @app.route("/api/extract/excel", methods=["POST"])
    @limit_export_response
    def extract_excel():
        """Parse a source configuration and download its vendor-native report."""
        try:
            payload = request.get_json(silent=True, cache=False) if request.is_json else request.form.to_dict()
            if not isinstance(payload, dict):
                return jsonify({"error": "Source request must be an object"}), 400
            source_vendor = request.form.get("source_vendor") or payload.get("source_vendor") or "fortigate"
            metrics = (
                SourceReportMetrics()
                if _parse_bool(request.form.get("collect_metrics") or payload.get("collect_metrics"))
                or _LOGGER.isEnabledFor(logging.DEBUG)
                else None
            )
            total_started = perf_counter()
            default_profile = ExcelExportProfile.FAST
            profile_value = request.form.get("excel_profile") or payload.get("excel_profile") or default_profile.value
            try:
                profile = ExcelExportProfile(profile_value)
            except (TypeError, ValueError):
                return jsonify({"error": "excel_profile must be one of: fast, full"}), 400
            if not isinstance(source_vendor, str):
                return jsonify({"error": "source_vendor must be a string"}), 400
            reporter = source_reporters.get(source_vendor)
            source_vendor = reporter.vendor_id
            entry = analyze_request_source(payload, source_vendor, metrics=metrics, use_cache=True)
            output = artifact_file_for_app(app)
            try:
                from fwmigrate.application.source.export import SourceExportService

                artifact = SourceExportService(_deps()).export_excel(
                    entry,
                    profile=profile,
                    metrics=metrics,
                    output=output,
                )
            except BaseException:
                output.close()
                raise
            response = artifact_response(artifact)
            if metrics is not None:
                metrics.total_duration_ms = (perf_counter() - total_started) * 1000
                _LOGGER.debug(
                    "Excel endpoint metrics: cache_hit=%s profile=%s %s",
                    False,
                    profile.value,
                    metrics.as_dict(),
                )
            return response
        except ArtifactStorageBusyError as exc:
            return jsonify({"error": str(exc), "error_code": "export_storage_busy"}), 429
        except ArtifactSizeLimitError as exc:
            return jsonify({"error": str(exc)}), 413
        except ExcelReportLimitError:
            return jsonify({"error": "Report exceeds Excel worksheet limits. Reduce the source scope and retry."}), 422
        except ExcelExportUnavailableError:
            return jsonify({"error": "Excel export is unavailable for this source."}), 503
        except ConfigurationDecodeError:
            return jsonify({"error": "Configuration file is not valid UTF-8.", "stage": "decode"}), 400
        except KeyError:
            return jsonify({"error": "Vendor-native Excel is not available"}), 422
        except (SourceSizeError, SourceCacheExpiredError):
            raise
        except ValueError:
            return jsonify({"success": False, "error": "Invalid source configuration"}), 400
        except HTTPException:
            raise
        except Exception:
            return jsonify({"error": "Source Excel export failed"}), 500

    def _run_where_used(forced_vendor: str | None = None):
        try:
            payload = request.get_json(silent=True, cache=False)
            if not isinstance(payload, dict):
                return jsonify({"success": False, "error": "Where-used request must be a JSON object"}), 400
            vendor = (forced_vendor or payload.get("source_vendor") or "").strip().lower()
            if vendor not in {"fortigate", "palo_alto", "juniper_srx", "cisco_asa", "cisco_ftd"}:
                return jsonify({"success": False, "error": "Unsupported where-used vendor"}), 400
            query = payload.get("query")
            if not isinstance(query, str) or not query.strip():
                return jsonify({"success": False, "error": "Search query is required"}), 400
            evidence = payload.get("source")
            if vendor == "cisco_ftd" and isinstance(evidence, dict) and evidence.get("format") == "fmc-backup-session-v1":
                from fwmigrate.collection.contracts import CollectionError

                if not offline_backup_access_allowed(current_app):
                    return jsonify(success=False, error="Offline FMC search is unavailable."), 403
                workspace = current_app.extensions.get("fmc_backup_workspace")
                if workspace is None:
                    return jsonify(success=False, error="FMC workspace expired."), 400
                try:
                    result = workspace.search(_source_session_id(), evidence.get("backup_id"),
                                              evidence.get("backup_revision_token"), query)
                except CollectionError as exc:
                    return jsonify(success=False, error=str(exc)), 400
                return jsonify(success=True, **result)
            from fwmigrate.application.source.analysis import SourceAnalysisService

            entry = analyze_request_source(payload, vendor, use_cache=True)
            result = SourceAnalysisService(_deps()).search_where_used(entry, query)
            return jsonify({"success": True, **result})
        except (SourceCacheExpiredError, SourceSizeError):
            raise
        except ConfigurationDecodeError:
            return jsonify({"success": False, "error": "Configuration file is not valid UTF-8."}), 400
        except ValueError as exc:
            return jsonify({"success": False, "error": safe_validation_message(exc, "Invalid where-used request")}), 400
        except HTTPException:
            raise
        except Exception:
            return jsonify({"success": False, "error": "Where-used search failed"}), 500

    @app.route("/api/source/where-used", methods=["POST"])
    def source_where_used():
        """Search source objects and references across supported vendor source state."""
        return _run_where_used()

    @app.route("/api/fg/where-used", methods=["POST"])
    def fg_where_used():
        """Search IPv4/CIDR/object references across FortiGate source state."""
        return _run_where_used("fortigate")

    @app.route("/api/pa/where-used", methods=["POST"])
    def pa_where_used():
        """Search IPv4/CIDR/object references across PAN-OS source state."""
        return _run_where_used("palo_alto")
