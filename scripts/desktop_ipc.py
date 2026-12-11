"""Run the desktop JSON-Lines backend over inherited stdin/stdout pipes."""

from __future__ import annotations

import argparse
from dataclasses import fields, is_dataclass
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from io import BytesIO
import json
import logging
import os
from pathlib import Path
import re
import shutil
import sys
import threading
from types import SimpleNamespace
from uuid import UUID
from zipfile import ZIP_DEFLATED, ZipFile

from fwmigrate.application.migration import MigrationApplicationService
from fwmigrate.application.chat import ChatApplicationError, ChatApplicationService
from fwmigrate.application.collection import CollectionApplicationError, CollectionApplicationService
from fwmigrate.application.diagnostics import DiagnosticsApplicationService
from fwmigrate.application.tsf import TsfApplicationError, TsfApplicationService
from fwmigrate.application.source import SourceApplicationService
from fwmigrate.application.source_preview import build_source_preview_section
from fwmigrate.application.source_tools import SourceToolsApplicationService
from fwmigrate.application.update import UpdateApplicationService, safe_update_error
from fwmigrate.application.source import SourceCacheExpiredError
from fwmigrate.application.simulators import run_packet_trace, run_policy_lookup, run_route_lookup
from fwmigrate.collection.snapshot import MAX_BYTES, parse_snapshot, sanitize_source
from fwmigrate.conversion.builtin import register_builtin_migration_workflows
from fwmigrate.conversion.workflow_registry import migration_workflows
from fwmigrate.collection.builtin import register_builtin_collectors
from fwmigrate.ipc.protocol import DeferredResponse, MAX_MESSAGE_BYTES, JsonLineDispatcher, RpcError
from fwmigrate.runtime.tasks import TaskFailure, TaskManager, TaskQueueFullError
from fwmigrate.runtime.tokens import ArtifactStore, FileTokenStore, MigrationArtifactStore
from fwmigrate.source_reporting import ExcelExportProfile, SourceReportMetrics, source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.source_reporting.web_report import normalize_web_report
from fwmigrate.web_support.analysis_cache import AnalysisCache, SealedSourceStore, default_cache_max_entries

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_LOGGER = logging.getLogger("fwmigrate.desktop_ipc")


def _build_dispatcher(
    files: FileTokenStore,
    artifacts: ArtifactStore,
    service: SourceApplicationService,
    *,
    tsf_service: TsfApplicationService | None = None,
    chat_service: ChatApplicationService | None = None,
    collection_service: CollectionApplicationService | None = None,
    live_collection_enabled: bool | None = None,
):
    dispatcher = JsonLineDispatcher()
    shutdown = {"requested": False}
    tasks = TaskManager(max_workers=2, max_pending=4)
    migration_artifacts = MigrationArtifactStore()
    shutdown["tasks"] = tasks
    collection_app = collection_service or CollectionApplicationService(service)
    source_tools = SourceToolsApplicationService(service)
    allow_live_collection = (
        os.environ.get("FWMIGRATE_WEB_MODE", "public") == "local"
        if live_collection_enabled is None else live_collection_enabled
    )

    def handshake(params):
        if params:
            raise RpcError("invalid_request", "Handshake params must be empty.")
        return {"protocol_version": 1, "features": [
            "desktop.frontend_api.v1",
            "desktop.task_run.v1",
            "source.restore",
            "system.capabilities", "system.reset", "file.register", "source.preview", "source.export_excel",
            "source.preview_section", "source.policy_lookup", "source.route_lookup", "source.packet_trace",
            "migration.prepare", "migration.requirements", "migration.approve", "migration.build", "migration.decisions.export",
            "migration.decisions.import", "migration.proposals", "migration.artifact.preview", "migration.command.preview",
            "migration.decisions.approve", "migration.interfaces.confirm", "migration.automation.run",
            "migration.target-intent.import", "migration.target-intent.export", "migration.rules.apply",
            "migration.mapping.import", "migration.export", "artifact.save", "task.start", "task.status", "task.cancel",
            "migration.pairs",
            "source.vendors", "source.lifecycle", "source.where_used", "source.exposure_probe",
            "source.config_diff", "source.sanitize", "source.portable_cli",
            "update.check", "update.install",
            "diagnostics.audit", "diagnostics.pm_lookup", "diagnostics.pm_lookup.export", "diagnostics.ssl_to_ipsec",
            "tsf.status", "tsf.files", "tsf.tree", "tsf.file", "tsf.file.search", "tsf.search", "tsf.download",
            "tsf.upload", "tsf.progress", "tsf.session.delete",
            "tsf.smart_search", "tsf.health", "tsf.health.export", "tsf.events.search",
            "tsf.logs.analyze", "tsf.logs.rows", "tsf.logs.export",
            "chat.state", "chat.key", "chat.ask", "chat.clear",
            "collection.test", "collection.collect", "collection.snapshot.import",
        ]}

    def capabilities(params):
        if params:
            raise RpcError("invalid_request", "Capabilities params must be empty.")
        return {"live_device_access": allow_live_collection, "max_upload_mb": 500, "tsf_max_zip_mb": 500}

    def update_check(params):
        if params:
            raise RpcError("invalid_request", "Update check params must be empty.")
        return UpdateApplicationService().check(is_local=allow_live_collection)

    def update_install(params):
        if params:
            raise TaskFailure("invalid_request", "Update install params must be empty.")
        try:
            return UpdateApplicationService().install(is_local=allow_live_collection)
        except (ValueError, RuntimeError) as exc:
            raise TaskFailure("update_failed", safe_update_error(exc)) from None

    def migration_pairs(params):
        if params:
            raise RpcError("invalid_request", "Migration pair params must be empty.")
        if not migration_workflows.list():
            register_builtin_migration_workflows()
        return {"success": True, "pairs": [row.public_metadata() for row in migration_workflows.list()]}

    def source_vendors(params):
        if params:
            raise RpcError("invalid_request", "Vendor listing params must be empty.")
        from fwmigrate.source_reporting import source_reporters
        from fwmigrate.collection import source_collectors

        active_collectors = {collector.vendor_id: collector for collector in source_collectors.list()}
        try:
            maximum = int(os.environ.get("FWMIGRATE_MAX_SOURCE_BYTES", 500 * 1024 * 1024))
        except ValueError:
            maximum = MAX_BYTES
        rows = []
        for reporter in source_reporters.list():
            collector = active_collectors.get(reporter.vendor_id)
            rows.append({
                "vendor_id": reporter.vendor_id,
                "display_name": getattr(reporter, "display_name", reporter.vendor_id),
                "file_extensions": list(reporter.supported_extensions),
                "max_source_bytes": maximum, "max_snapshot_bytes": MAX_BYTES,
                "web_report": True,
                "live_collection": bool(allow_live_collection and collector is not None),
                "collection": ({"method": collector.method, "connection_fields": collector.fields}
                               if collector is not None else None),
            })
        return {"success": True, "sources": rows}

    def source_evidence(params):
        vendor = params.get("source_vendor", params.get("vendor"))
        if not isinstance(vendor, str):
            raise TaskFailure("invalid_request", "A source vendor is required.")
        evidence = params.get("source")
        if not isinstance(evidence, dict):
            digest = params.get("source_digest")
            if not isinstance(digest, str):
                raise TaskFailure("invalid_request", "Source evidence is required.")
            try:
                evidence = service.source_evidence(vendor, digest, source_name=params.get("source_name"))
            except ValueError:
                raise TaskFailure("source_expired", "Source analysis expired; reopen the configuration.") from None
        return vendor, evidence

    def source_analysis(params):
        vendor = params.get("source_vendor", params.get("vendor"))
        if not isinstance(vendor, str):
            raise TaskFailure("invalid_request", "A source vendor is required.")
        evidence = params.get("source")
        if isinstance(evidence, dict):
            try:
                return vendor, service.analyze_evidence(vendor, evidence, use_cache=True)
            except ValueError:
                raise TaskFailure("invalid_source", "Source evidence is invalid.") from None
        digest = params.get("source_digest")
        if not isinstance(digest, str):
            raise TaskFailure("invalid_request", "Source evidence is required.")
        try:
            return vendor, service.analyze_reference(vendor, digest, source_name=params.get("source_name"))
        except ValueError:
            raise TaskFailure("source_expired", "Source analysis expired; reopen the configuration.") from None

    def source_lifecycle(params):
        return SourceToolsApplicationService.lifecycle(params.get("vendor", ""), params)

    def source_where_used(params):
        vendor, entry = source_analysis(params)
        return source_tools.where_used(vendor, entry, params.get("query", ""))

    def source_exposure_probe(params):
        if not allow_live_collection:
            raise TaskFailure("live_device_access_disabled", "Live exposure probing is disabled in this desktop runtime.")
        vendor, entry = source_analysis(params)
        return source_tools.exposure_probe(vendor, entry)

    def source_sanitize(params):
        vendor = params.get("source_vendor", params.get("vendor", ""))
        if isinstance(params.get("file_token"), str):
            try:
                text, name = files.consume_text(params["file_token"])
            except ValueError:
                raise TaskFailure("invalid_file", "Selected configuration is invalid or expired.") from None
            evidence = {"vendor": vendor, "source_text": text, "source_name": name}
        elif isinstance(params.get("file_text"), str):
            evidence = {"vendor": vendor, "source_text": params["file_text"], "source_name": params.get("source_name", "")}
        else:
            vendor, evidence = source_evidence(params)
        return source_tools.sanitize(vendor, evidence, params)

    def source_config_diff(params):
        vendor, evidence = source_evidence(params)
        comparison = params.get("comparison_text")
        token = params.get("comparison_file_token")
        if token is not None:
            try:
                comparison, name = files.consume_text(token)
            except (TypeError, ValueError):
                raise TaskFailure("invalid_file", "Comparison configuration is invalid or expired.") from None
        else:
            name = params.get("comparison_name", "Comparison")
        return source_tools.config_diff(vendor, evidence, comparison, name)

    def source_portable_cli(params):
        if isinstance(params.get("file_token"), str):
            try:
                text, name = files.consume_text(params["file_token"])
            except ValueError:
                raise TaskFailure("invalid_file", "Selected FortiGate configuration is invalid or expired.") from None
            evidence = {"vendor": "fortigate", "source_text": text, "source_name": name}
        elif isinstance(params.get("file_text"), str):
            evidence = {"vendor": "fortigate", "source_text": params["file_text"], "source_name": params.get("source_name", "")}
        else:
            _vendor, evidence = source_evidence({**params, "source_vendor": "fortigate"})
        return source_tools.portable_cli(evidence, params)

    def reset_session(params):
        if params:
            raise RpcError("invalid_request", "Reset params must be empty.")
        service.clear()
        tasks.clear_completed()
        tsf.reset()
        chat.reset()
        files.clear()
        artifacts.clear()
        migration_artifacts.clear()
        return {"success": True}

    def migration_artifact_ref(pair_id, source_digest, artifact, *, result=None):
        token = migration_artifacts.put(pair_id, source_digest, artifact)
        summary = {"artifact_token": token}
        if isinstance(artifact, dict):
            for key in ("artifact_id", "envelope_type", "source_digest", "command_count", "command_sha256", "file_sha256"):
                value = artifact.get(key)
                if isinstance(value, (str, int, float, bool)) or value is None:
                    summary[key] = value
            files_map = artifact.get("files")
            if isinstance(files_map, dict):
                summary["files"] = {
                    name: {key: row.get(key) for key in ("sha256", "byte_count") if key in row}
                    for name, row in files_map.items() if isinstance(name, str) and isinstance(row, dict)
                }
            report = artifact.get("report")
            if isinstance(report, dict):
                normalized = _jsonable(report)
                if len(json.dumps(normalized, ensure_ascii=False).encode("utf-8")) <= 512 * 1024:
                    summary["report"] = normalized
        response = {"success": True, "artifact_token": token, "artifact": summary}
        if isinstance(result, dict):
            for key in (
                "plan_status", "counts", "render_summary", "missing_mappings", "blocking_reasons",
                "target_warnings", "target_findings", "target_plan_findings", "coverage",
                "validation", "recommendations", "support_guidance", "target_evidence_changed",
            ):
                value = result.get(key)
                if value is not None:
                    normalized = _jsonable(value)
                    if len(json.dumps(normalized, ensure_ascii=False).encode("utf-8")) <= 256 * 1024:
                        response[key] = normalized
            for key in ("artifact_id", "command_count", "command_sha256"):
                if key in result:
                    response[key] = result[key]
        return response

    def migration_artifact_value(params, pair_id, source_digest):
        token = params.get("artifact_token")
        if isinstance(token, str):
            try:
                return migration_artifacts.get(token, pair_id, source_digest)
            except ValueError:
                raise TaskFailure("artifact_expired", "Migration artifact expired or does not match this source.") from None
        artifact = params.get("artifact")
        if isinstance(artifact, dict):
            return artifact
        raise TaskFailure("invalid_request", "A migration artifact token is required.")

    def register_file(params):
        path = params.get("path")
        if not isinstance(path, str) or not path:
            raise RpcError("invalid_request", "A selected file path is required.")
        try:
            return {"file_token": files.register(path)}
        except (OSError, ValueError):
            raise RpcError("invalid_file", "Selected file is missing or exceeds the desktop upload limit.") from None

    def source_text(params):
        vendor = params.get("vendor")
        if not isinstance(vendor, str):
            raise RpcError("invalid_request", "A source vendor is required.")
        if "file_token" in params:
            if "source_text" in params:
                raise RpcError("invalid_request", "Provide a file token or source text, not both.")
            try:
                text, name = files.consume_text(params["file_token"])
            except (TypeError, ValueError):
                raise RpcError("invalid_file", "Selected file is invalid, expired, or not UTF-8.") from None
        else:
            text = params.get("source_text")
            name = params.get("source_name")
            if not isinstance(text, str) or not text:
                raise RpcError("invalid_request", "Source text is required.")
            if len(text.encode("utf-8")) > MAX_BYTES:
                raise RpcError("source_too_large", "Source configuration exceeds the size limit.")
            if name is not None and (not isinstance(name, str) or len(name) > 255):
                raise RpcError("invalid_request", "Source name is invalid.")
        return vendor, sanitize_source(vendor, text), name

    def source_preview(params):
        vendor, text, name = source_text(params)
        metrics = SourceReportMetrics() if params.get("collect_metrics") is True else None
        entry = service.analyze_text(vendor, text, source_name=name, metrics=metrics, use_cache=True)
        reporter = source_reporters.get(vendor)
        preview_options = {"include_source_commands": False} if vendor == "fortigate" else {}
        if vendor in {"fortigate", "palo_alto"} and params.get("defer_details") is True:
            preview_options["defer_details"] = True
        report = normalize_web_report(reporter.build_preview(entry.analysis, **preview_options), vendor, copy=False)
        if vendor in {"fortigate", "palo_alto"} and params.get("defer_details") is True:
            summary = report["summary"]
            report["deferred_sections"] = {
                "addresses": summary["objects"]["addresses"],
                "source_inventory": summary["records"],
            }
            if vendor == "fortigate" and len(text.encode("utf-8")) <= 2 * 1024 * 1024:
                policies = report.get("sections", {}).get("policies")
                if isinstance(policies, list) and policies:
                    report["deferred_sections"]["policies"] = len(policies)
                    report["sections"]["policies"] = []
        evidence = {"vendor": vendor, "source_name": name, "source_digest": entry.source_digest}
        if vendor == "cisco_asa" or len(text.encode("utf-8")) <= 2 * 1024 * 1024:
            evidence["source_text"] = text
        result = {"success": True, **report, "source_evidence": evidence, "source_digest": entry.source_digest}
        if metrics is not None:
            result["diagnostics"] = {"metrics": metrics.as_dict()}
        return result

    def source_restore(params):
        vendor = params.get("vendor", params.get("source_vendor"))
        evidence = params.get("source")
        expected_digest = evidence.get("source_digest") if isinstance(evidence, dict) else None
        if not isinstance(vendor, str) or not isinstance(evidence, dict) or not isinstance(expected_digest, str):
            raise TaskFailure("invalid_request", "A vendor and complete source evidence are required.")
        try:
            entry = service.analyze_evidence(vendor, evidence, use_cache=True)
        except ValueError:
            raise TaskFailure("invalid_source", "Source evidence is invalid or expired.") from None
        if entry.source_digest != expected_digest:
            raise TaskFailure("source_mismatch", "Source evidence does not match its saved digest.")
        return {"source_digest": entry.source_digest}

    def export_excel(params):
        vendor = params.get("vendor")
        digest = params.get("source_digest")
        if not isinstance(vendor, str) or not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
            raise RpcError("invalid_request", "A valid vendor and source digest are required.")
        profile_value = params.get("profile", "fast")
        try:
            profile = ExcelExportProfile(profile_value)
        except (TypeError, ValueError):
            raise RpcError("invalid_request", "Excel profile must be fast or full.") from None
        try:
            entry = service.analyze_digest(vendor, digest, source_name=params.get("source_name"))
        except ValueError:
            raise RpcError("source_expired", "Source analysis expired; reopen the configuration.") from None
        reporter = source_reporters.get(vendor)
        return artifacts.create_with(
            f"firewall_inventory_{vendor}.xlsx",
            lambda output: reporter.export_excel(entry.analysis, output, profile=profile, source_name=entry.source_name),
        )

    def preview_section(params):
        vendor, digest, section = params.get("source_vendor"), params.get("source_digest"), params.get("section")
        if vendor not in {"fortigate", "palo_alto"} or not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
            raise RpcError("invalid_request", "A valid vendor and source digest are required.")
        if section not in {"addresses", "source_inventory", "policies"} or (section == "policies" and vendor != "fortigate"):
            raise RpcError("invalid_request", "Preview section is not supported.")
        try:
            entry = service.analyze_digest(vendor, digest, source_name=params.get("source_name"))
        except ValueError:
            raise RpcError("source_expired", "Source analysis expired; reopen the configuration.") from None
        reporter = source_reporters.get(vendor)
        try:
            return build_source_preview_section(reporter, entry.analysis, vendor, section)
        except ValueError:
            raise RpcError("invalid_request", "Preview section is not supported.") from None

    def save_artifact(params):
        token, destination = params.get("artifact_token"), params.get("destination")
        if not isinstance(token, str) or not isinstance(destination, str) or not destination:
            raise RpcError("invalid_request", "Artifact token and native save destination are required.")
        try:
            return artifacts.save(token, destination)
        except (OSError, ValueError):
            raise RpcError("artifact_save_failed", "Artifact could not be saved to the selected destination.") from None

    def run_simulator(operation, params):
        vendor, digest = params.get("source_vendor"), params.get("source_digest")
        if vendor not in {"fortigate", "palo_alto"}:
            raise TaskFailure("invalid_request", "Simulators support fortigate and palo_alto only.")
        if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
            raise TaskFailure("invalid_request", "A valid source digest is required.")
        try:
            entry = service.analyze_digest(vendor, digest, source_name=params.get("source_name"))
        except SourceCacheExpiredError:
            raise TaskFailure("source_expired", "Source analysis expired; reopen the configuration.") from None
        return operation(vendor, entry.analysis, params)

    diagnostics = DiagnosticsApplicationService(service)
    tsf = tsf_service or TsfApplicationService()
    shutdown["tsf"] = tsf
    chat = chat_service or ChatApplicationService()
    chat_env_fallback = os.environ.get("FWMIGRATE_WEB_MODE", "public") == "local"

    def run_diagnostic(operation, params, *, include_vdom=False):
        vendor, digest = params.get("source_vendor"), params.get("source_digest")
        if not isinstance(vendor, str) or not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
            raise TaskFailure("invalid_request", "A valid source vendor and digest are required.")
        try:
            return {"success": True, **operation(vendor, digest, **{
                **({"source_name": params["source_name"]} if isinstance(params.get("source_name"), str) else {}),
                **({"vdom": params["vdom"]} if include_vdom and isinstance(params.get("vdom"), str) else {}),
            })}
        except SourceCacheExpiredError:
            raise TaskFailure("source_expired", "Source analysis expired; reopen the configuration.") from None
        except ValueError as exc:
            raise TaskFailure("invalid_request", str(exc)) from None

    def security_audit(params):
        return run_diagnostic(diagnostics.security_audit, params)

    def pm_lookup(params):
        return run_diagnostic(diagnostics.pm_lookup, params)

    def pm_lookup_export(params):
        vendor, digest = params.get("source_vendor"), params.get("source_digest")
        if not isinstance(vendor, str) or not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
            raise TaskFailure("invalid_request", "A valid source vendor and digest are required.")
        try:
            content = diagnostics.export_pm_lookup(
                vendor,
                digest,
                **({"source_name": params["source_name"]} if isinstance(params.get("source_name"), str) else {}),
            )
        except SourceCacheExpiredError:
            raise TaskFailure("source_expired", "Source analysis expired; reopen the configuration.") from None
        except ValueError as exc:
            raise TaskFailure("invalid_request", str(exc)) from None
        return artifacts.create(content, f"{vendor}_pm_lookup.xlsx")

    def ssl_to_ipsec(params):
        return run_diagnostic(diagnostics.ssl_to_ipsec, params, include_vdom=True)

    def run_tsf(operation, params):
        try:
            return operation(params)
        except TsfApplicationError as exc:
            raise TaskFailure("invalid_request" if exc.status == 400 else "tsf_not_found", str(exc)) from None

    def tsf_status(params):
        return run_tsf(lambda value: tsf.status(value.get("session_id", "")), params)

    def tsf_files(params):
        return run_tsf(lambda value: tsf.files(value.get("session_id", "")), params)

    def tsf_tree(params):
        return run_tsf(lambda value: tsf.tree(value.get("session_id", ""), value.get("path", "")), params)

    def tsf_file(params):
        return run_tsf(lambda value: tsf.preview_file(
            value.get("session_id", ""), value.get("path", ""), value.get("page", 0), value.get("jump_line", 0),
        ), params)

    def tsf_file_search(params):
        return run_tsf(lambda value: tsf.search_file(
            value.get("session_id", ""), value.get("path", ""), value.get("query", ""), value.get("max_matches", 200),
        ), params)

    def tsf_search(params):
        return run_tsf(lambda value: tsf.search(
            value.get("session_id", ""), value.get("mode", "filename"), value.get("query", ""),
        ), params)

    def tsf_download(params):
        def create(value):
            path, name = tsf.resolve_download_file(value.get("session_id", ""), value.get("path", ""))
            with path.open("rb") as source_file:
                return artifacts.create_with(name, lambda output: shutil.copyfileobj(source_file, output))

        return run_tsf(create, params)

    def tsf_upload(params):
        token = params.get("file_token")
        if not isinstance(token, str) or not token:
            raise RpcError("invalid_request", "A selected TSF archive file token is required.")
        try:
            path, name = files.consume_path(token)
            return tsf.submit_archive(path, name)
        except ValueError:
            raise RpcError("invalid_file", "Selected TSF archive is invalid or expired.") from None
        except TsfApplicationError as exc:
            raise RpcError("tsf_upload_failed", str(exc)) from None

    def tsf_progress(params):
        return run_tsf(lambda value: tsf.progress(value.get("job_id", "")), params)

    def tsf_delete_session(params):
        return run_tsf(lambda value: tsf.delete_session(value.get("session_id", "")), params)

    def tsf_smart_search(params):
        return run_tsf(lambda value: tsf.smart_search(
            value.get("session_id", ""), value.get("query", ""), mode=value.get("mode", "Any keyword"),
            scope=value.get("scope", "All files"), path_filter=value.get("path_filter", ""),
            context=value.get("context", 5),
        ), params)

    def tsf_health(params):
        return run_tsf(lambda value: tsf.health(value.get("session_id", "")), params)

    def tsf_health_export(params):
        def create(value):
            data, filename, _mime = tsf.export_health(
                value.get("session_id", ""), fmt=value.get("format", "excel"), customer=value.get("customer", ""),
            )
            return artifacts.create(data, filename)

        return run_tsf(create, params)

    def tsf_events_search(params):
        return run_tsf(lambda value: tsf.events_search(
            value.get("session_id", ""), path_filter=value.get("path_filter", "show_log_system"),
            query=value.get("query", "critical,error,warning,failed"),
        ), params)

    def tsf_logs_analyze(params):
        token = params.get("file_token")
        if token is not None:
            if not isinstance(token, str):
                raise TaskFailure("invalid_request", "A diagnostic file token is invalid.")
            try:
                path, filename = files.consume_path(token)
            except (OSError, ValueError):
                raise TaskFailure("invalid_file", "Selected diagnostic file is invalid or expired.") from None
            return run_tsf(lambda _value: tsf.analyze_logs(filename=filename, file_path=path), params)
        return run_tsf(lambda value: tsf.analyze_logs(
            session_id=value.get("session_id", ""), rel_path=value.get("rel_path", ""),
        ), params)

    def tsf_logs_rows(params):
        return run_tsf(lambda value: tsf.log_rows(
            value.get("scan_id", ""), categories=value.get("categories"), levels=value.get("levels"),
            query=value.get("query", ""), view=value.get("view", "timeline"),
            page=value.get("page", 1), page_size=value.get("page_size"),
        ), params)

    def tsf_logs_export(params):
        def create(value):
            data, filename, _mime = tsf.export_logs(
                value.get("scan_id", ""), categories=value.get("categories"), levels=value.get("levels"),
                query=value.get("query", ""), fmt=value.get("format", "excel"), customer=value.get("customer", ""),
            )
            return artifacts.create(data, filename)

        return run_tsf(create, params)

    def chat_state(params):
        session_id = params.get("session_id")
        if session_id is not None and not isinstance(session_id, str):
            raise RpcError("invalid_request", "Chat session id is invalid.")
        return chat.state(session_id, allow_env_fallback=chat_env_fallback)

    def chat_key(params):
        session_id, api_key = params.get("session_id"), params.get("api_key")
        if session_id is not None and not isinstance(session_id, str):
            raise RpcError("invalid_request", "Chat session id is invalid.")
        if api_key is not None and not isinstance(api_key, str):
            raise RpcError("invalid_request", "Chat API key must be a string.")
        return chat.set_key(session_id, api_key, allow_env_fallback=chat_env_fallback)

    def chat_ask(params):
        session_id, payload = params.get("session_id"), params.get("payload")
        if session_id is not None and not isinstance(session_id, str):
            raise TaskFailure("invalid_request", "Chat session id is invalid.")
        if not isinstance(payload, dict):
            raise TaskFailure("invalid_request", "Chat request body must be an object.")
        try:
            return chat.ask(session_id, payload, allow_env_fallback=chat_env_fallback)
        except ChatApplicationError as exc:
            code = "chat_context_missing" if exc.status == 404 else "invalid_request"
            raise TaskFailure(code, str(exc)) from None

    def chat_clear(params):
        session_id = params.get("session_id")
        if session_id is not None and not isinstance(session_id, str):
            raise RpcError("invalid_request", "Chat session id is invalid.")
        return chat.clear(session_id)

    def collection_operation(method, params):
        if method != "collection.snapshot.import" and not allow_live_collection:
            raise TaskFailure("live_collection_disabled", "Live collection is disabled in this desktop runtime.")
        try:
            if method == "collection.test":
                return collection_app.test_connection(params.get("vendor"), params.get("connection"))
            if method == "collection.collect":
                result = collection_app.collect(params.get("vendor"), params.get("connection"))
            else:
                token = params.get("file_token")
                if isinstance(token, str):
                    try:
                        path, _filename = files.consume_path(token)
                        if path.stat().st_size > MAX_BYTES:
                            raise ValueError("snapshot is too large")
                        raw = path.read_bytes()
                    except (OSError, ValueError):
                        raise TaskFailure("invalid_file", "Selected snapshot is invalid, expired, or too large.") from None
                elif isinstance(params.get("snapshot_json"), str):
                    raw = params["snapshot_json"].encode("utf-8")
                    if len(raw) > 2 * 1024 * 1024:
                        raise TaskFailure("invalid_file", "Use the desktop file picker for snapshots larger than 2 MB.")
                else:
                    raise TaskFailure("invalid_request", "A snapshot file token is required.")
                result = collection_app.import_snapshot(raw, max_bytes=MAX_BYTES)
        except CollectionApplicationError as exc:
            code = "live_collection_failed" if exc.status == 502 else "invalid_request"
            raise TaskFailure(code, str(exc)) from None

        snapshot = result.pop("snapshot", None)
        if snapshot is not None:
            payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            artifact = artifacts.create(payload, "collection_snapshot.json")
            result["snapshot_artifact"] = artifact
            result["snapshot"] = {
                "vendor": snapshot.get("vendor"), "source_name": snapshot.get("source_name"),
                "source_text": (snapshot.get("source_text", "")
                                if len(str(snapshot.get("source_text", "")).encode("utf-8")) <= 2 * 1024 * 1024 else ""),
                "source_digest": result.get("source_digest"),
            }
        return result

    def policy_lookup(params):
        return run_simulator(run_policy_lookup, params)

    def route_lookup(params):
        return run_simulator(run_route_lookup, params)

    def packet_trace(params):
        return run_simulator(run_packet_trace, params)

    def migration_prepare(params):
        pair_id = params.get("pair_id")
        if not isinstance(pair_id, str) or pair_id.count("_to_") != 1:
            raise TaskFailure("invalid_request", "A migration pair is required.")
        options = params.get("options", {})
        if not isinstance(options, dict):
            raise TaskFailure("invalid_request", "Migration options must be an object.")
        try:
            pair_id, entry, target_context = migration_source(params)
            review = MigrationApplicationService().prepare_pair(
                pair_id, entry, options, target_context=target_context,
            )
        except SourceCacheExpiredError:
            raise TaskFailure("source_expired", "Source analysis expired; reopen the configuration.") from None
        except (KeyError, TypeError, ValueError):
            raise TaskFailure("migration_invalid", "Migration request is invalid, incomplete or blocked.") from None
        result = _jsonable(review)
        if isinstance(result, dict):
            result.setdefault("success", True)
            result.setdefault("source_digest", entry.source_digest)
        return result

    def migration_source(params):
        pair_id = params.get("pair_id")
        if not isinstance(pair_id, str) or pair_id.count("_to_") != 1:
            raise TaskFailure("invalid_request", "A migration pair is required.")
        source_vendor = pair_id.split("_to_", 1)[0]
        digest = params.get("source_digest")
        if isinstance(digest, str) and _DIGEST_RE.fullmatch(digest):
            try:
                entry = service.analyze_reference(source_vendor, digest, source_name=params.get("source_name"))
            except SourceCacheExpiredError:
                raise TaskFailure("source_expired", "Source analysis expired; reopen the configuration.") from None
        else:
            evidence = params.get("source")
            if not isinstance(evidence, dict):
                raise TaskFailure("invalid_request", "Source evidence is required.")
            try:
                entry = service.analyze_evidence(source_vendor, evidence, use_cache=True)
            except (TypeError, ValueError):
                raise TaskFailure("invalid_request", "Source evidence is invalid or does not match the migration pair.") from None
        target_context = None
        target_evidence = params.get("target_source")
        target_digest = params.get("target_source_digest")
        if target_evidence is None and isinstance(target_digest, str) and _DIGEST_RE.fullmatch(target_digest):
            try:
                target_evidence = service.source_evidence(
                    pair_id.split("_to_", 1)[1], target_digest,
                    source_name=params.get("target_source_name"),
                )
            except ValueError:
                raise TaskFailure("source_expired", "Target analysis expired; reopen the destination configuration.") from None
        if target_evidence is not None:
            if not isinstance(target_evidence, dict):
                raise TaskFailure("invalid_request", "Target evidence is invalid.")
            target_vendor = target_evidence.get(
                "vendor", target_evidence.get("source_vendor", pair_id.split("_to_", 1)[1]),
            )
            target_text = target_evidence.get("source_text")
            metadata = params.get("target_metadata")
            if (not isinstance(target_vendor, str) or target_vendor != pair_id.split("_to_", 1)[1]
                    or (metadata is not None and not isinstance(metadata, dict))):
                raise TaskFailure("invalid_request", "Target evidence does not match the migration pair.")
            metadata = metadata or {}
            try:
                target_entry = service.analyze_evidence(target_vendor, target_evidence, use_cache=True)
            except (TypeError, ValueError):
                raise TaskFailure("invalid_request", "Target evidence is invalid.") from None
            if pair_id == "fortigate_to_palo_alto":
                if params.get("workflow_mode", (params.get("options") or {}).get("workflow_mode")) == "OFFLINE_EXPORT":
                    target_context = None
                    return pair_id, entry, target_context
                app = MigrationApplicationService._pair_application(pair_id)
                if not isinstance(target_text, str) or not target_text:
                    raise TaskFailure("invalid_request", "PAN-OS target evidence requires native XML text.")
                devices = tuple(app.target_devices(target_entry.analysis))
                selected_device = params.get("target_device", (params.get("options") or {}).get("target_device"))
                selected_device = selected_device or (devices[0] if len(devices) == 1 else None)
                if selected_device is not None and selected_device not in devices:
                    raise TaskFailure("invalid_request", "Selected target device is not in the uploaded configuration.")
                from fwmigrate.vendors.palo_alto.config_fingerprint import (
                    BASELINE_FORMAT,
                    destination_fingerprint,
                )

                metadata = {
                    "vendor": "palo_alto",
                    "config_digest": target_entry.source_digest,
                    "device": selected_device,
                    "serial": app.target_serial(target_entry.analysis, selected_device),
                    "baseline_sha256": destination_fingerprint(target_text),
                    "baseline_format": BASELINE_FORMAT,
                }
            elif target_text is None and isinstance(target_evidence.get("format"), str):
                try:
                    target_text = parse_snapshot(json.dumps(target_evidence).encode("utf-8")).source_text
                except ValueError:
                    raise TaskFailure("invalid_request", "Target snapshot is invalid.") from None
            target_context = SimpleNamespace(
                analysis=target_entry.analysis,
                source_text=target_text,
                metadata=metadata,
                digest=target_entry.source_digest,
                selected_device=selected_device if pair_id == "fortigate_to_palo_alto" else metadata.get("selected_device"),
                devices=devices if pair_id == "fortigate_to_palo_alto" else (
                    tuple(metadata.get("devices", ())) if isinstance(metadata.get("devices", ()), (list, tuple)) else ()
                ),
            )
        return pair_id, entry, target_context

    def migration_approve(params):
        pair_id, entry, target_context = migration_source(params)
        options = params.get("options", {})
        draft = params.get("draft")
        selected = params.get("selected_items", params.get("selected_groups"))
        if not isinstance(options, dict) or not isinstance(draft, dict) or not isinstance(selected, list):
            raise TaskFailure("invalid_request", "Migration options, draft and selected items are required.")
        try:
            result = MigrationApplicationService().approve_pair(
                pair_id, entry, options, draft, selected, target_context=target_context,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise TaskFailure("migration_invalid", "Migration approval is invalid, incomplete or blocked.") from exc
        if isinstance(result, dict) and result.get("success") is True:
            return _jsonable(result)
        return {"success": True, "approval": _jsonable(result)}

    def migration_build(params):
        pair_id, entry, target_context = migration_source(params)
        options = params.get("options", {})
        approval = params.get("approval", params.get("decision_document"))
        if isinstance(options, dict) and "decision_document" not in options and isinstance(params.get("decision_document"), dict):
            options = {**options, "decision_document": params["decision_document"]}
        if not isinstance(options, dict) or not isinstance(approval, dict):
            raise TaskFailure("invalid_request", "Migration options and approval are required.")
        try:
            result = MigrationApplicationService().build_pair_artifact(
                pair_id, entry, options, approval, target_context=target_context,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise TaskFailure("migration_invalid", "Migration approval is invalid, incomplete or blocked.") from exc
        artifact = result.get("artifact") if pair_id == "fortigate_to_palo_alto" and isinstance(result, dict) else result
        return migration_artifact_ref(pair_id, entry.source_digest, artifact, result=result)

    def migration_decisions_export(params):
        pair_id, entry, target_context = migration_source(params)
        options = params.get("options", {})
        if not isinstance(options, dict):
            raise TaskFailure("invalid_request", "Migration options must be an object.")
        try:
            return {"success": True, "document": _jsonable(
                MigrationApplicationService().export_pair_decisions(
                    pair_id, entry, options, target_context=target_context,
                )
            )}
        except (KeyError, TypeError, ValueError) as exc:
            raise TaskFailure("migration_invalid", "Migration decision export is invalid or unsupported.") from exc

    def migration_decisions_import(params):
        pair_id, entry, _target_context = migration_source(params)
        if "document" not in params:
            raise TaskFailure("invalid_request", "A migration decision document is required.")
        try:
            result = MigrationApplicationService().import_pair_decisions(pair_id, entry, params["document"])
        except (KeyError, TypeError, ValueError) as exc:
            raise TaskFailure("migration_invalid", "Migration decision document is invalid or belongs to another source.") from exc
        if isinstance(result, dict) and "decision_document" in result:
            return {"success": True, **_jsonable(result)}
        return {"success": True, "options": _jsonable(result)}

    def migration_proposals(params):
        pair_id, entry, target_context = migration_source(params)
        options = params.get("options", {})
        if not isinstance(options, dict):
            raise TaskFailure("invalid_request", "Migration options must be an object.")
        try:
            return _jsonable(MigrationApplicationService().propose_pair(
                pair_id, entry, options, target_context=target_context,
            ))
        except (KeyError, TypeError, ValueError) as exc:
            raise TaskFailure("migration_invalid", "Migration proposal is invalid or blocked.") from exc

    def migration_artifact_preview(params):
        pair_id = params.get("pair_id")
        if not isinstance(pair_id, str):
            raise TaskFailure("invalid_request", "A migration pair is required.")
        if isinstance(params.get("artifact_token"), str):
            pair_id, entry, _target_context = migration_source(params)
            artifact = migration_artifact_value(params, pair_id, entry.source_digest)
        else:
            artifact = params.get("artifact")
            if not isinstance(artifact, dict):
                raise TaskFailure("invalid_request", "A migration artifact is required.")
        try:
            return {"success": True, **_jsonable(
                MigrationApplicationService().preview_pair_artifact(pair_id, artifact)
            )}
        except (KeyError, TypeError, ValueError) as exc:
            raise TaskFailure("migration_invalid", "Migration artifact is invalid or has no preview.") from exc

    def migration_command_preview(params):
        pair_id = params.get("pair_id")
        artifact = params.get("artifact")
        if not isinstance(pair_id, str):
            raise TaskFailure("invalid_request", "A migration pair is required.")
        if pair_id in {"cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"} and artifact is None:
            pair_id, entry, target_context = migration_source(params)
            options = params.get("options", {})
            if not isinstance(options, dict):
                raise TaskFailure("invalid_request", "Migration options must be an object.")
            try:
                return MigrationApplicationService().preview_pair_commands(
                    pair_id, entry, options, target_context=target_context,
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise TaskFailure("migration_invalid", "Migration command preview is invalid or blocked.") from exc
        if isinstance(params.get("artifact_token"), str):
            pair_id, entry, _target_context = migration_source(params)
            artifact = migration_artifact_value(params, pair_id, entry.source_digest)
        if not isinstance(artifact, dict):
            raise TaskFailure("invalid_request", "A migration artifact is required.")
        try:
            return {"success": True, **MigrationApplicationService().command_preview_pair_artifact(pair_id, artifact)}
        except (KeyError, TypeError, ValueError) as exc:
            raise TaskFailure("migration_invalid", "Migration artifact is invalid or has no command preview.") from exc

    def migration_palo_alto_action(action):
        def run_action(params):
            pair_id = params.get("pair_id", "fortigate_to_palo_alto")
            if pair_id != "fortigate_to_palo_alto":
                raise TaskFailure("invalid_request", "This operation is specific to FortiGate to Palo Alto.")
            request = {**params, "pair_id": pair_id}
            pair_id, entry, target_context = migration_source(request)
            try:
                return _jsonable(MigrationApplicationService().palo_alto_action(
                    action, entry, request, target_context=target_context,
                ))
            except (KeyError, TypeError, ValueError) as exc:
                raise TaskFailure("migration_invalid", "Migration operation is invalid, stale or blocked.") from exc
        return run_action

    def migration_mapping_import(params):
        raw = params.get("yaml")
        if not isinstance(raw, str):
            raise TaskFailure("invalid_request", "A YAML migration mapping is required.")
        try:
            import yaml
            mapping = yaml.safe_load(raw) or {}
            if not isinstance(mapping, dict):
                raise ValueError("Mapping YAML must contain an object")
            app = MigrationApplicationService._pair_application("fortigate_to_palo_alto")
            app.PANMigrationOptions(**mapping)
        except (TypeError, ValueError, yaml.YAMLError):
            raise TaskFailure("migration_invalid", "Migration mapping is invalid.") from None
        return {"success": True, "mapping": mapping}

    def migration_export(params):
        pair_id, entry, target_context = migration_source(params)
        action = params.get("action")
        artifact = params.get("artifact")
        options = params.get("options", {})
        if not isinstance(action, str) or not isinstance(options, dict):
            raise TaskFailure("invalid_request", "An export action is required.")
        if isinstance(params.get("artifact_token"), str):
            artifact = migration_artifact_value(params, pair_id, entry.source_digest)
        legacy_commands = pair_id in {"cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"} and action == "commands"
        if action != "bundle" and not legacy_commands and not isinstance(artifact, dict):
            raise TaskFailure("invalid_request", "A verified migration artifact is required.")
        try:
            files_to_export = MigrationApplicationService().build_pair_export_files(
                pair_id, entry, action=action, artifact=artifact, options=options,
                target_context=target_context,
            )
            if len(files_to_export) == 1 and action != "bundle":
                filename, content = next(iter(files_to_export.items()))
            else:
                filename = f"migration_{pair_id}.zip"
                output = BytesIO()
                with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
                    for name, content in files_to_export.items():
                        archive.writestr(name, content)
                content = output.getvalue()
            return {"success": True, **artifacts.create(content, filename)}
        except (KeyError, TypeError, ValueError) as exc:
            raise TaskFailure("migration_invalid", "Migration export is invalid, incomplete or blocked.") from exc

    def shutdown_runtime(params):
        if params:
            raise RpcError("invalid_request", "Shutdown params must be empty.")
        shutdown["requested"] = True
        return {"stopping": True}

    task_operations = {
        "source.preview": source_preview,
        "source.preview_section": preview_section,
        "source.restore": source_restore,
        "source.lifecycle": source_lifecycle,
        "update.check": update_check,
        "update.install": update_install,
        "source.where_used": source_where_used,
        "source.exposure_probe": source_exposure_probe,
        "source.config_diff": source_config_diff,
        "source.sanitize": source_sanitize,
        "source.portable_cli": source_portable_cli,
        "source.export_excel": export_excel,
        "source.policy_lookup": policy_lookup,
        "source.route_lookup": route_lookup,
        "source.packet_trace": packet_trace,
        "diagnostics.audit": security_audit,
        "diagnostics.pm_lookup": pm_lookup,
        "diagnostics.pm_lookup.export": pm_lookup_export,
        "diagnostics.ssl_to_ipsec": ssl_to_ipsec,
        "tsf.status": tsf_status,
        "tsf.files": tsf_files,
        "tsf.tree": tsf_tree,
        "tsf.file": tsf_file,
        "tsf.file.search": tsf_file_search,
        "tsf.search": tsf_search,
        "tsf.download": tsf_download,
        "tsf.session.delete": tsf_delete_session,
        "tsf.smart_search": tsf_smart_search,
        "tsf.health": tsf_health,
        "tsf.health.export": tsf_health_export,
        "tsf.events.search": tsf_events_search,
        "tsf.logs.analyze": tsf_logs_analyze,
        "tsf.logs.rows": tsf_logs_rows,
        "tsf.logs.export": tsf_logs_export,
        "chat.ask": chat_ask,
        "collection.test": lambda params: collection_operation("collection.test", params),
        "collection.collect": lambda params: collection_operation("collection.collect", params),
        "collection.snapshot.import": lambda params: collection_operation("collection.snapshot.import", params),
        "migration.prepare": migration_prepare,
        "migration.requirements": migration_prepare,
        "migration.approve": migration_approve,
        "migration.build": migration_build,
        "migration.decisions.export": migration_decisions_export,
        "migration.decisions.import": migration_decisions_import,
        "migration.proposals": migration_proposals,
        "migration.artifact.preview": migration_artifact_preview,
        "migration.command.preview": migration_command_preview,
        "migration.decisions.approve": migration_palo_alto_action("decisions.approve"),
        "migration.interfaces.confirm": migration_palo_alto_action("interfaces.confirm"),
        "migration.automation.run": migration_palo_alto_action("automation.run"),
        "migration.target-intent.import": migration_palo_alto_action("target-intent.import"),
        "migration.target-intent.export": migration_palo_alto_action("target-intent.export"),
        "migration.rules.apply": migration_palo_alto_action("rules.apply"),
        "migration.mapping.import": migration_mapping_import,
        "migration.export": migration_export,
    }

    def task_start(params):
        method, task_params = params.get("method"), params.get("params", {})
        operation = task_operations.get(method) if isinstance(method, str) else None
        if operation is None or not isinstance(task_params, dict):
            raise RpcError("invalid_request", "Task method or params are not supported.")
        try:
            return {"task_id": tasks.submit(lambda: operation(task_params))}
        except TaskQueueFullError:
            raise RpcError("backpressure", "Desktop task queue is full; retry shortly.") from None

    def task_run(params):
        task_id, method, task_params = params.get("task_id"), params.get("method"), params.get("params", {})
        operation = task_operations.get(method) if isinstance(method, str) else None
        if (not isinstance(task_id, str) or not task_id or len(task_id) > 128
                or operation is None or not isinstance(task_params, dict)):
            raise RpcError("invalid_request", "Task id, method, or params are not supported.")

        def start(on_settle):
            try:
                tasks.submit_async(task_id, lambda: operation(task_params), on_settle)
            except TaskQueueFullError:
                on_settle(error={"code": "backpressure", "message": "Desktop task queue is full; retry shortly."})
            except ValueError:
                on_settle(error={"code": "invalid_request", "message": "Task id is invalid or already in use."})

        return DeferredResponse(start)

    def task_status(params):
        task_id = params.get("task_id")
        status = tasks.status(task_id) if isinstance(task_id, str) else None
        if status is None:
            raise RpcError("task_not_found", "Desktop task is missing or expired.")
        return status

    def task_cancel(params):
        task_id = params.get("task_id")
        if not isinstance(task_id, str):
            raise RpcError("invalid_request", "A task id is required.")
        return {"cancelled": tasks.cancel_async(task_id) or tasks.cancel(task_id)}

    dispatcher.register("system.handshake", handshake)
    dispatcher.register("system.capabilities", capabilities)
    dispatcher.register("update.check", update_check)
    dispatcher.register("migration.pairs", migration_pairs)
    dispatcher.register("source.vendors", source_vendors)
    dispatcher.register("system.reset", reset_session)
    dispatcher.register("system.shutdown", shutdown_runtime)
    dispatcher.register("file.register", register_file)
    dispatcher.register("source.preview", source_preview)
    dispatcher.register("source.export_excel", export_excel)
    dispatcher.register("source.preview_section", preview_section)
    dispatcher.register("artifact.save", save_artifact)
    dispatcher.register("task.start", task_start)
    dispatcher.register("task.run", task_run)
    dispatcher.register("task.status", task_status)
    dispatcher.register("task.cancel", task_cancel)
    dispatcher.register("tsf.upload", tsf_upload)
    dispatcher.register("tsf.progress", tsf_progress)
    dispatcher.register("chat.state", chat_state)
    dispatcher.register("chat.key", chat_key)
    dispatcher.register("chat.clear", chat_clear)
    return dispatcher, shutdown


def run(input_stream=None, output_stream=None) -> int:
    input_stream = input_stream or sys.stdin.buffer
    output_stream = output_stream or sys.stdout.buffer
    register_builtin_source_reporters()
    local_mode = os.environ.get("FWMIGRATE_WEB_MODE", "public") == "local"
    register_builtin_collectors()
    default_max_bytes = 500 * 1024 * 1024 if local_mode else MAX_BYTES
    max_bytes = int(os.environ.get("FWMIGRATE_MAX_SOURCE_BYTES", default_max_bytes))
    cache_entries = default_cache_max_entries("local")
    service = SourceApplicationService(
        AnalysisCache(max_entries=cache_entries), SealedSourceStore(max_entries=cache_entries)
    )
    files = FileTokenStore(max_bytes=max_bytes)
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(
        files, artifacts, service, live_collection_enabled=local_mode,
    )
    output_lock = threading.Lock()

    def write_response(response: bytes) -> None:
        with output_lock:
            output_stream.write(response)
            output_stream.flush()

    try:
        while not shutdown["requested"]:
            line = input_stream.readline(MAX_MESSAGE_BYTES + 1)
            if not line:
                break
            if len(line) > MAX_MESSAGE_BYTES:
                while line and not line.endswith(b"\n"):
                    line = input_stream.readline(64 * 1024)
                response = JsonLineDispatcher._response(None, error={
                    "code": "message_too_large", "message": "IPC message exceeds the size limit."
                })
            else:
                response = dispatcher.dispatch_async(line.rstrip(b"\r\n"), write_response)
            if response is not None:
                write_response(response)
    except BrokenPipeError:
        _LOGGER.info("Native IPC pipe closed.")
        return 1
    finally:
        shutdown_tasks = shutdown.get("tasks")
        if isinstance(shutdown_tasks, TaskManager):
            shutdown_tasks.close()
        shutdown_tsf = shutdown.get("tsf")
        if isinstance(shutdown_tsf, TsfApplicationService):
            shutdown_tsf.close()
        artifacts.close()
    return 0


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    return run()


def _jsonable(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Enum):
        return _jsonable(value.value)
    if isinstance(value, (date, datetime, UUID, Path, Decimal)):
        return str(value)
    if hasattr(value, "model_dump") and callable(value.model_dump):
        return _jsonable(value.model_dump())
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return _jsonable(value.to_dict())
    if is_dataclass(value) and not isinstance(value, type):
        return {field.name: _jsonable(getattr(value, field.name)) for field in fields(value)}
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [_jsonable(item) for item in sorted(value, key=repr)]
    if isinstance(value, bytes):
        return value.decode("utf-8")
    raise TypeError(f"Unsupported IPC result type: {type(value).__name__}")


if __name__ == "__main__":
    raise SystemExit(main())
