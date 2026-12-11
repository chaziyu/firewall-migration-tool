import json
import io
import os
from pathlib import Path
from runpy import run_path
import subprocess
import sys
import time
import zipfile

from flask import has_app_context

from fwmigrate.application.source import SourceApplicationService
from fwmigrate.application.tsf import TsfApplicationService
from fwmigrate.application.chat import ChatApplicationService
from fwmigrate.application.collection import CollectionApplicationService
from fwmigrate.collection.contracts import CollectedSource, CollectionPart, CollectionStatus
from fwmigrate.collection.registry import SourceCollectorRegistry
from fwmigrate.collection.builtin import register_builtin_collectors
from fwmigrate.conversion.builtin import register_builtin_migration_planners, register_builtin_migration_workflows
from fwmigrate.conversion.workflow_registry import migration_workflows
from fwmigrate.ipc.protocol import PROTOCOL_VERSION
from fwmigrate.runtime.tokens import ArtifactStore, FileTokenStore
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.web_support.analysis_cache import AnalysisCache, SealedSourceStore
from fwmigrate.web_support.chat_service import ChatSessionStore
from fwmigrate.web import create_app
from scripts.desktop_ipc import _build_dispatcher, run


def _call(dispatcher, request_id, method, params):
    raw = json.dumps({"version": PROTOCOL_VERSION, "id": request_id, "method": method, "params": params}).encode()
    return json.loads(dispatcher.dispatch(raw))


def _task_result(dispatcher, request_id, method, params):
    started = _call(dispatcher, f"{request_id}-start", "task.start", {
        "method": method, "params": params,
    })["result"]
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status = _call(dispatcher, f"{request_id}-status", "task.status", {
            "task_id": started["task_id"],
        })["result"]
        if status["status"] == "COMPLETED":
            return status["result"]
        if status["status"] in {"FAILED", "TIMED_OUT", "CANCELLED"}:
            raise AssertionError(status)
        time.sleep(0.01)
    raise AssertionError(f"Desktop IPC task {method} did not finish")


def test_ipc_backend_previews_file_and_saves_excel_without_flask(tmp_path):
    register_builtin_source_reporters()
    source_path = tmp_path / "source.conf"
    source_path.write_text("config system global\n    set hostname IPC_TEST\nend\n", encoding="utf-8")
    cache = AnalysisCache(max_entries=2)
    sealed = SealedSourceStore(max_entries=2)
    service = SourceApplicationService(cache, sealed)
    files = FileTokenStore(max_bytes=1024 * 1024)
    artifacts = ArtifactStore()
    dispatcher, _ = _build_dispatcher(files, artifacts, service)
    try:
        assert not has_app_context()
        token = _call(dispatcher, "1", "file.register", {"path": str(source_path)})["result"]["file_token"]
        preview = _call(dispatcher, "2", "source.preview", {
            "vendor": "fortigate", "file_token": token, "defer_details": True,
        })
        assert preview["ok"] is True
        assert preview["result"]["source_evidence"]["source_name"] == "source.conf"
        assert preview["result"]["source_evidence"]["source_text"]
        assert preview["result"]["source_digest"]

        exported = _call(dispatcher, "3", "source.export_excel", {
            "vendor": "fortigate", "source_digest": preview["result"]["source_digest"], "profile": "fast",
        })
        saved = _call(dispatcher, "4", "artifact.save", {
            "artifact_token": exported["result"]["artifact_token"],
            "destination": str(tmp_path / "inventory.xlsx"),
        })

        assert exported["ok"] is True
        assert saved["ok"] is True
        assert (tmp_path / "inventory.xlsx").read_bytes().startswith(b"PK")
        assert not has_app_context()
    finally:
        artifacts.close()


def test_ipc_offline_diagnostics_match_http_and_export_pm_workbooks(tmp_path):
    register_builtin_source_reporters()
    repo_root = Path(__file__).resolve().parents[2]
    fixtures = (
        ("fortigate", repo_root / "tests" / "fixtures" / "fortigate" / "identity_authentication_full.conf"),
        ("palo_alto", repo_root / "tests" / "fixtures" / "palo_alto" / "all_targets_explicit.xml"),
    )
    service = SourceApplicationService(AnalysisCache(max_entries=4), SealedSourceStore(max_entries=4))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    try:
        assert not has_app_context()
        for index, (vendor, fixture) in enumerate(fixtures):
            source_text = fixture.read_text(encoding="utf-8")
            preview = _call(dispatcher, f"diag-preview-{index}", "source.preview", {
                "vendor": vendor, "source_text": source_text, "source_name": fixture.name,
            })["result"]
            payload = {
                "source_vendor": vendor,
                "source_digest": preview["source_digest"],
                "source_name": fixture.name,
            }
            for path, method in (("/api/source/audit", "diagnostics.audit"),
                                 ("/api/source/pm-lookup", "diagnostics.pm_lookup")):
                http = client.post(path, json={**payload, "source": {"vendor": vendor, "source_text": source_text}})
                assert http.status_code == 200, http.get_json()
                ipc = _task_result(dispatcher, f"diag-{index}-{method}", method, payload)
                assert ipc == http.get_json()

            http_export = client.post("/api/source/pm-lookup/export", json={
                **payload, "source": {"vendor": vendor, "source_text": source_text},
            })
            assert http_export.status_code == 200
            exported = _task_result(dispatcher, f"diag-export-{index}", "diagnostics.pm_lookup.export", payload)
            saved_path = tmp_path / f"{vendor}-pm.xlsx"
            saved = _call(dispatcher, f"diag-save-{index}", "artifact.save", {
                "artifact_token": exported["artifact_token"], "destination": str(saved_path),
            })
            assert saved["ok"] is True
            assert saved_path.read_bytes().startswith(b"PK")
            assert http_export.data.startswith(b"PK")

        vendor, fixture = fixtures[0]
        source_text = fixture.read_text(encoding="utf-8")
        preview = _call(dispatcher, "ssl-preview", "source.preview", {
            "vendor": vendor, "source_text": source_text, "source_name": fixture.name,
        })["result"]
        payload = {"source_vendor": vendor, "source_digest": preview["source_digest"], "source_name": fixture.name}
        http = client.post("/api/source/ssl-to-ipsec", json={
            **payload, "source": {"vendor": vendor, "source_text": source_text},
        })
        assert http.status_code == 200, http.get_json()
        assert _task_result(dispatcher, "ssl-diagnostic", "diagnostics.ssl_to_ipsec", payload) == http.get_json()
        assert not has_app_context()
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_collection_is_local_only_and_snapshot_moves_as_artifact(tmp_path):
    register_builtin_source_reporters()
    register_builtin_collectors()
    source_text = "config system global\n    set hostname IPC_COLLECTION\nend\n"

    class FakeCollector:
        vendor_id = "fortigate"
        method = "ssh"

        def validate_options(self, connection):
            if connection != {"host": "fixture"}:
                raise ValueError("invalid")
            return connection

        def test_connection(self, _options):
            return None

        def collect(self, _options):
            return CollectedSource(
                vendor_id="fortigate", source_text=source_text, source_name="fixture.conf", method="ssh",
                status=CollectionStatus.PARTIAL,
                parts=(CollectionPart("configuration", "PARTIAL", complete=False, count=1),),
            )

    registry = SourceCollectorRegistry()
    collector = FakeCollector()
    registry.register(collector)
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    collection = CollectionApplicationService(service, collector_registry=registry)
    artifacts = ArtifactStore()
    files = FileTokenStore(max_bytes=1024 * 1024)
    dispatcher, shutdown = _build_dispatcher(
        files, artifacts, service, collection_service=collection, live_collection_enabled=True,
    )
    try:
        caps = _call(dispatcher, "caps", "system.capabilities", {})["result"]
        assert caps["live_device_access"] is True
        collected = _task_result(dispatcher, "collect", "collection.collect", {
            "vendor": "fortigate", "connection": {"host": "fixture"},
        })
        assert collected["collection"]["status"] == "PARTIAL"
        assert collected["snapshot"]["source_text"] == source_text
        artifact = collected["snapshot_artifact"]
        destination = tmp_path / "snapshot.json"
        saved = _call(dispatcher, "save", "artifact.save", {
            "artifact_token": artifact["artifact_token"], "destination": str(destination),
        })
        assert saved["ok"] is True
        snapshot = json.loads(destination.read_text(encoding="utf-8"))
        assert snapshot["source_text"] == source_text

        imported_file = tmp_path / "import.json"
        imported_file.write_text(json.dumps(snapshot), encoding="utf-8")
        token = _call(dispatcher, "register", "file.register", {"path": str(imported_file)})["result"]["file_token"]
        imported = _task_result(dispatcher, "import", "collection.snapshot.import", {"file_token": token})
        assert imported["success"] is True
        assert imported["source_digest"] == collected["source_digest"]
        assert imported["snapshot_artifact"]["filename"] == "collection_snapshot.json"
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_live_collection_capability_and_calls_are_disabled_by_default():
    service = SourceApplicationService(AnalysisCache(max_entries=1), SealedSourceStore(max_entries=1))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service,
                                               live_collection_enabled=False)
    try:
        assert _call(dispatcher, "caps", "system.capabilities", {})["result"]["live_device_access"] is False
        started = _call(dispatcher, "start", "task.start", {
            "method": "collection.collect", "params": {"vendor": "fortigate", "connection": {}},
        })["result"]
        deadline = time.monotonic() + 2
        status = None
        while time.monotonic() < deadline:
            status = _call(dispatcher, "status", "task.status", {"task_id": started["task_id"]})["result"]
            if status["status"] == "FAILED":
                break
            time.sleep(0.01)
        assert status["error"]["code"] == "live_collection_disabled"
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_tsf_archive_session_and_file_operations_match_http(tmp_path):
    register_builtin_source_reporters()
    archive_path = tmp_path / "techsupport.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("var/log/pan/mp-log.log", "first line\ncritical: tunnel down 192.0.2.15\nlast line\n")
        archive.writestr("opt/pancfg/running-config.xml", "<config><hostname>IPC-TSF</hostname></config>")
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    tsf_service = TsfApplicationService(sessions_root=tmp_path / "sessions", max_zip_mb=10)
    files = FileTokenStore(max_bytes=1024 * 1024)
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(files, artifacts, service, tsf_service=tsf_service)
    client = create_app({
        "TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path / "sessions"),
    }).test_client()
    try:
        token = _call(dispatcher, "tsf-file", "file.register", {"path": str(archive_path)})["result"]["file_token"]
        uploaded = _call(dispatcher, "tsf-upload", "tsf.upload", {"file_token": token})["result"]
        assert uploaded["success"] is True
        deadline = time.monotonic() + 5
        progress = None
        while time.monotonic() < deadline:
            progress = _call(dispatcher, "tsf-progress", "tsf.progress", {"job_id": uploaded["job_id"]})["result"]
            if progress["status"] in {"done", "error"}:
                break
            time.sleep(0.01)
        assert progress and progress["status"] == "done", progress
        session_id = progress["session_id"]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status = _call(dispatcher, "tsf-index-status", "task.start", {
                "method": "tsf.status", "params": {"session_id": session_id},
            })["result"]
            current = _call(dispatcher, "tsf-index-poll", "task.status", {"task_id": status["task_id"]})["result"]
            if current.get("status") == "COMPLETED" and current["result"].get("content_ready"):
                break
            time.sleep(0.01)
        assert current["status"] == "COMPLETED" and current["result"]["content_ready"]
        assert not has_app_context()

        checks = (
            ("/api/tsf/status?session_id={sid}", "tsf.status", {"session_id": session_id}),
            ("/api/tsf/files?session_id={sid}", "tsf.files", {"session_id": session_id}),
            ("/api/tsf/tree?session_id={sid}&path=var/log", "tsf.tree", {"session_id": session_id, "path": "var/log"}),
            ("/api/tsf/file?session_id={sid}&path=var/log/pan/mp-log.log&jump_line=2", "tsf.file", {
                "session_id": session_id, "path": "var/log/pan/mp-log.log", "jump_line": 2,
            }),
            ("/api/tsf/file/search?session_id={sid}&path=var/log/pan/mp-log.log&q=critical", "tsf.file.search", {
                "session_id": session_id, "path": "var/log/pan/mp-log.log", "query": "critical",
            }),
            ("/api/tsf/search?session_id={sid}&mode=filename&q=running-config", "tsf.search", {
                "session_id": session_id, "mode": "filename", "query": "running-config",
            }),
        )
        for index, (path, method, params) in enumerate(checks):
            http = client.get(path.format(sid=session_id))
            assert http.status_code == 200, http.get_json()
            ipc = _task_result(dispatcher, f"tsf-check-{index}", method, params)
            assert ipc == http.get_json()

        advanced = (
            ("/api/tsf/smart-search", "tsf.smart_search", {
                "session_id": session_id, "query": "critical", "mode": "Any keyword",
                "scope": "All files", "path_filter": "", "context": 2,
            }),
            ("/api/tsf/health?session_id={sid}", "tsf.health", {"session_id": session_id}),
            ("/api/tsf/events/search", "tsf.events.search", {
                "session_id": session_id, "path_filter": "mp-log.log", "query": "critical,error,warning",
            }),
        )
        for index, (path, method, params) in enumerate(advanced):
            http = client.post(path, json=params) if "?" not in path and path.startswith("/api/tsf/") and method != "tsf.health" else client.get(path.format(sid=session_id))
            assert http.status_code == 200, http.get_json()
            assert _task_result(dispatcher, f"tsf-advanced-{index}", method, params) == http.get_json()

        log_params = {"session_id": session_id, "rel_path": "var/log/pan/mp-log.log"}
        http_log = client.post("/api/tsf/logs/analyze", json=log_params)
        assert http_log.status_code == 200, http_log.get_json()
        ipc_log = _task_result(dispatcher, "tsf-log-analyze", "tsf.logs.analyze", log_params)
        http_log_body = http_log.get_json()
        http_scan_id = http_log_body.pop("scan_id")
        ipc_scan_id = ipc_log.pop("scan_id")
        assert ipc_log == http_log_body

        rows_path = f"/api/tsf/logs/rows?scan_id={http_scan_id}&view=timeline&page=1&page_size=25"
        http_rows = client.get(rows_path)
        ipc_rows = _task_result(dispatcher, "tsf-log-rows", "tsf.logs.rows", {
            "scan_id": ipc_scan_id, "view": "timeline", "page": 1, "page_size": 25,
        })
        assert ipc_rows == http_rows.get_json()

        http_health_export = client.post("/api/tsf/health/export", json={
            "session_id": session_id, "format": "excel", "customer": "Parity Test",
        })
        health_export = _task_result(dispatcher, "tsf-health-export", "tsf.health.export", {
            "session_id": session_id, "format": "excel", "customer": "Parity Test",
        })
        health_path = tmp_path / "health.xlsx"
        assert _call(dispatcher, "tsf-health-save", "artifact.save", {
            "artifact_token": health_export["artifact_token"], "destination": str(health_path),
        })["ok"] is True
        assert http_health_export.status_code == 200 and http_health_export.data.startswith(b"PK")
        assert health_path.read_bytes().startswith(b"PK")

        http_log_export = client.post("/api/tsf/logs/export", json={
            "scan_id": http_scan_id, "format": "excel", "customer": "Parity Test",
        })
        log_export = _task_result(dispatcher, "tsf-log-export", "tsf.logs.export", {
            "scan_id": ipc_scan_id, "format": "excel", "customer": "Parity Test",
        })
        log_path = tmp_path / "diagnostics.xlsx"
        assert _call(dispatcher, "tsf-log-save", "artifact.save", {
            "artifact_token": log_export["artifact_token"], "destination": str(log_path),
        })["ok"] is True
        assert http_log_export.status_code == 200 and http_log_export.data.startswith(b"PK")
        assert log_path.read_bytes().startswith(b"PK")

        http_download = client.get(f"/api/tsf/download?session_id={session_id}&path=opt/pancfg/running-config.xml")
        downloaded = _task_result(dispatcher, "tsf-download", "tsf.download", {
            "session_id": session_id, "path": "opt/pancfg/running-config.xml",
        })
        saved_path = tmp_path / "running-config.xml"
        saved = _call(dispatcher, "tsf-save", "artifact.save", {
            "artifact_token": downloaded["artifact_token"], "destination": str(saved_path),
        })
        assert saved["ok"] is True
        assert saved_path.read_bytes() == http_download.data

        removed = _task_result(dispatcher, "tsf-delete", "tsf.session.delete", {"session_id": session_id})
        assert removed == {"success": True}
        assert client.get(f"/api/tsf/status?session_id={session_id}").status_code == 404
    finally:
        shutdown["tasks"].close()
        tsf_service.close()
        artifacts.close()


def test_ipc_chat_and_http_share_injected_application_service():
    register_builtin_source_reporters()
    chat_service = ChatApplicationService(
        ChatSessionStore(),
        ask_function=lambda **params: (True, f"answer:{params['question']}"),
    )
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(
        FileTokenStore(max_bytes=1024), artifacts, service, chat_service=chat_service,
    )
    app = create_app({"TESTING": True, "WEB_MODE": "local", "CHAT_APPLICATION_SERVICE": chat_service})
    client = app.test_client()
    try:
        key_state = _call(dispatcher, "chat-key", "chat.key", {"api_key": "session-secret-key-1234"})["result"]
        assert key_state["key_status"]["configured"] is True
        assert "session-secret-key-1234" not in json.dumps(key_state)
        session_id = key_state["session_id"]
        client.set_cookie("fwmigrate_chat_sid", session_id)

        ipc_state = _call(dispatcher, "chat-state", "chat.state", {"session_id": session_id})["result"]
        assert client.get("/api/chat").get_json() == ipc_state

        payload = {
            "question": "Which interface is mentioned?",
            "vendor": "fortigate",
            "filename": "chat.conf",
            "source_text": "config system global\n    set hostname TEST\nend\n",
        }
        http_response = client.post("/api/chat", json=payload).get_json()
        assert http_response["reply"] == "answer:Which interface is mentioned?"

        assert _call(dispatcher, "chat-clear", "chat.clear", {"session_id": session_id})["result"] == {"ok": True}
        ipc_response = _task_result(dispatcher, "chat-ask", "chat.ask", {
            "session_id": session_id, "payload": payload,
        })
        ipc_response.pop("session_id")
        ipc_response.pop("created")
        assert ipc_response == http_response
        assert _call(dispatcher, "chat-clear-2", "chat.clear", {"session_id": session_id})["result"] == {"ok": True}
        assert _call(dispatcher, "chat-state-2", "chat.state", {"session_id": session_id})["result"]["history"] == []
    finally:
        shutdown["tasks"].close()
        shutdown["tsf"].close()
        artifacts.close()


def test_ipc_migration_prepare_builds_palo_alto_deterministic_review_without_flask(tmp_path):
    register_builtin_source_reporters()
    repo_root = Path(__file__).resolve().parents[2]
    source_text = (repo_root / "tests" / "fixtures" / "fortigate" / "p0_migration_critical.conf").read_text(encoding="utf-8")
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    try:
        preview = _call(dispatcher, "preview", "source.preview", {
            "vendor": "fortigate", "source_text": source_text, "source_name": "migration.conf",
        })["result"]
        options = {"workflow_mode": "OFFLINE_EXPORT"}
        request = {
            "pair_id": "fortigate_to_palo_alto",
            "source_digest": preview["source_digest"],
            "source_name": "migration.conf",
            "options": options,
        }
        review = _task_result(dispatcher, "migration", "migration.prepare", request)

        assert review["success"] is True
        assert review["source_digest"] == preview["source_digest"]
        assert isinstance(review["draft"]["digest"], str)
        assert review["decision_document"]["draft_required"] is True
        ready_groups = [
            row["decision_key"] for row in review["draft"]["decisions"] if row.get("status") == "READY"
        ] + [
            row["group_key"] for row in review["draft"]["configuration"] if row.get("status") == "READY"
        ]
        ready_groups = list(dict.fromkeys(ready_groups))
        if ready_groups:
            approval = _task_result(dispatcher, "approval", "migration.approve", {
                **request,
                "draft": review["draft"],
                "draft_digest": review["draft"]["digest"],
                "selected_groups": ready_groups,
            })
            assert approval["success"] is True
            assert approval["decision_document"]["design_approval"]["draft_digest"] == review["draft"]["digest"]
            exported = _task_result(dispatcher, "decision-export", "migration.decisions.export", {
                **request, "options": {**options, "decision_document": approval["decision_document"]},
            })
            imported = _task_result(dispatcher, "decision-import", "migration.decisions.import", {
                **request, "document": exported["document"],
            })
            assert imported["decision_document"]["source_digest"] == preview["source_digest"]
            assert imported["decision_document"]["design_approval"]["draft_digest"] == review["draft"]["digest"]
            automation = _task_result(dispatcher, "automation", "migration.automation.run", {
                **request, "decision_document": approval["decision_document"], "enabled_policies": [],
            })
            assert automation["success"] is True and automation["stable"] is True
            intent_export = _task_result(dispatcher, "intent-export", "migration.target-intent.export", {
                **request, "decision_document": approval["decision_document"],
            })
            assert intent_export["success"] is True
            intent_import = _task_result(dispatcher, "intent-import", "migration.target-intent.import", {
                **request, "decision_document": approval["decision_document"],
                "intent": {}, "enabled_policies": [],
            })
            assert intent_import["success"] is True
            mapping = _task_result(dispatcher, "mapping-import", "migration.mapping.import", {"yaml": "{}"})
            assert mapping == {"success": True, "mapping": {}}
            approved_document = approval["decision_document"]
            built = _task_result(dispatcher, "build", "migration.build", {
                **request,
                "options": {**options, "decision_document": approved_document},
                "decision_document": approved_document,
            })
            assert built["success"] is True
            assert built["artifact"]["report"]["source"]["digest"] == preview["source_digest"]
            web_client = create_app({
                "TESTING": True, "WEB_MODE": "local", "WORKSPACE_SIGNING_KEY": "d" * 32,
            }).test_client()
            web_preview = web_client.post("/api/preview", data={
                "source_vendor": "fortigate",
                "file": (io.BytesIO(source_text.encode("utf-8")), "migration.conf"),
            }, content_type="multipart/form-data")
            assert web_preview.status_code == 200, web_preview.get_json()
            web_payload = {
                "source": web_preview.get_json()["source_evidence"],
                "workflow_mode": "OFFLINE_EXPORT",
            }
            web_review = web_client.post("/api/migration/design/prepare", json=web_payload)
            assert web_review.status_code == 200, web_review.get_json()
            assert web_review.get_json()["draft"]["digest"] == review["draft"]["digest"]
            web_rows = web_review.get_json()["draft"]
            web_selected = [row["decision_key"] for row in web_rows["decisions"] if row.get("status") == "READY"]
            web_selected += [row["group_key"] for row in web_rows["configuration"] if row.get("status") == "READY"]
            web_approval = web_client.post("/api/migration/design/approve", json={
                **web_payload,
                "decision_document": web_review.get_json()["decision_document"],
                "draft": web_rows,
                "draft_digest": web_rows["digest"],
                "selected_groups": list(dict.fromkeys(web_selected)),
            })
            assert web_approval.status_code == 200, web_approval.get_json()
            web_built = web_client.post("/api/migrate", json={
                **web_payload,
                "decision_document": web_approval.get_json()["decision_document"],
            })
            assert web_built.status_code == 200, web_built.get_json()
            assert built["command_sha256"] == web_built.get_json()["command_sha256"]
            web_download = web_client.post("/api/migration/download", json={
                "source": web_payload["source"], "artifact": web_built.get_json()["artifact"],
            })
            assert web_download.status_code == 200
            command_preview = _task_result(dispatcher, "commands", "migration.command.preview", {
                "pair_id": "fortigate_to_palo_alto", "artifact_token": built["artifact_token"],
                "source_digest": preview["source_digest"], "source_name": "migration.conf",
            })
            assert command_preview["success"] is True
            assert command_preview["command_sha256"] == built["command_sha256"]
            bundle = _task_result(dispatcher, "bundle", "migration.export", {
                **request,
                "action": "bundle",
                "artifact_token": built["artifact_token"],
            })
            saved = _call(dispatcher, "bundle-save", "artifact.save", {
                "artifact_token": bundle["artifact_token"],
                "destination": str(tmp_path / "migration.zip"),
            })
            assert saved["ok"] is True
            bundle_path = tmp_path / "migration.zip"
            assert bundle_path.read_bytes().startswith(b"PK")
            with zipfile.ZipFile(bundle_path) as archive:
                assert set(archive.namelist()) == {"palo_alto_config.set", "source_inventory.xlsx"}
                assert archive.read("palo_alto_config.set") == web_download.data
                assert archive.read("source_inventory.xlsx").startswith(b"PK")
            command_file = _task_result(dispatcher, "command-export", "migration.export", {
                **request, "action": "commands", "artifact_token": built["artifact_token"],
            })
            command_saved = _call(dispatcher, "command-save", "artifact.save", {
                "artifact_token": command_file["artifact_token"],
                "destination": str(tmp_path / "palo_alto_config.set"),
            })
            assert command_saved["ok"] is True
            assert (tmp_path / "palo_alto_config.set").read_bytes() == web_download.data
        assert not has_app_context()
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_fortigate_to_srx_proposals_match_http(tmp_path):
    register_builtin_source_reporters()
    source_text = (Path(__file__).resolve().parents[1] / "fixtures" / "fortigate" / "p0_migration_critical.conf").read_text(encoding="utf-8")
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, _ = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    try:
        preview = _call(dispatcher, "preview", "source.preview", {
            "vendor": "fortigate", "source_text": source_text, "source_name": "migration.conf",
        })["result"]
        options = {"source_vdom": "root", "target_mode": "standalone"}
        payload = {
            "pair_id": "fortigate_to_juniper_srx",
            "source_digest": preview["source_digest"],
            "source_name": "migration.conf",
            "options": options,
        }
        ipc = _task_result(dispatcher, "proposals", "migration.proposals", payload)

        web_client = create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()
        web_preview = web_client.post("/api/preview", data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(source_text.encode("utf-8")), "migration.conf"),
        }, content_type="multipart/form-data")
        assert web_preview.status_code == 200, web_preview.get_json()
        web = web_client.post("/api/migration/fortigate_to_juniper_srx/proposals", json={
            "source": web_preview.get_json()["source_evidence"],
            "options": options,
        })

        assert web.status_code == 200, web.get_json()
        assert ipc == web.get_json()
        assert ipc["hardware_verified"] is False
        assert ipc["approval_required"] is True
    finally:
        artifacts.close()


def test_ipc_prepare_and_decision_roundtrip_cover_all_migration_pairs():
    register_builtin_source_reporters()
    register_builtin_migration_planners()
    register_builtin_migration_workflows()
    root = Path(__file__).resolve().parents[1]
    source_texts = {
        "fortigate": (root / "fixtures" / "fortigate" / "p0_migration_critical.conf").read_text(encoding="utf-8"),
        "palo_alto": (root / "fixtures" / "palo_alto" / "integrated_firewall.xml").read_text(encoding="utf-8"),
        "cisco_asa": run_path(str(root / "web" / "test_cisco_asa_collection_transport.py"))["SINGLE_CONFIG"],
        "checkpoint": run_path(str(root / "web" / "test_web_checkpoint_to_palo_alto.py"))["_cp_source_text"](),
    }
    service = SourceApplicationService(AnalysisCache(max_entries=8), SealedSourceStore(max_entries=8))
    sources = {
        vendor: service.analyze_text(vendor, text, source_name="migration.conf", use_cache=True)
        for vendor, text in source_texts.items()
    }
    artifacts = ArtifactStore()
    dispatcher, _ = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    web_client = create_app({
        "TESTING": True, "WEB_MODE": "local", "API_RATE_LIMIT_PER_MINUTE": 10000,
    }).test_client()
    try:
        pairs = migration_workflows.list()
        assert len(pairs) == 14
        for index, pair in enumerate(pairs):
            source = sources[pair.source_vendor]
            request = {
                "pair_id": pair.pair_id,
                "source_digest": source.source_digest,
                "source_name": source.source_name,
                "options": {},
            }
            review = _task_result(dispatcher, f"review-{index}", "migration.prepare", request)
            assert review["success"] is True, pair.pair_id
            assert review["source_digest"] == source.source_digest, pair.pair_id
            prefix = pair.api_prefix
            if pair.pair_id in {"cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"}:
                action = "review"
            else:
                action = "design/prepare"
            path = "/api/migration/design/prepare" if pair.pair_id == "fortigate_to_palo_alto" else f"{prefix}/{action}"
            web_response = web_client.post(path, json={
                "source": {
                    "vendor": pair.source_vendor,
                    "source_text": source_texts[pair.source_vendor],
                    "source_name": "migration.conf",
                },
                "options": {},
            })
            assert web_response.status_code == 200, (pair.pair_id, web_response.get_json())
            web_review = web_response.get_json()
            assert web_review["source_digest"] == review["source_digest"], pair.pair_id
            if isinstance(review.get("draft"), dict):
                assert web_review["draft"]["digest"] == review["draft"]["digest"], pair.pair_id
            else:
                assert web_review["plan"] == review["plan"], pair.pair_id
            if pair.pair_id not in {"cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"}:
                exported = _task_result(dispatcher, f"export-{index}", "migration.decisions.export", request)
                imported = _task_result(dispatcher, f"import-{index}", "migration.decisions.import", {
                    **request, "document": exported["document"],
                })
                assert imported["success"] is True, pair.pair_id
                decision_path = (
                    "/api/migration/decisions/export"
                    if pair.pair_id == "fortigate_to_palo_alto"
                    else f"{prefix}/decisions/export"
                )
                web_payload = {
                    "source": {
                        "vendor": pair.source_vendor,
                        "source_text": source_texts[pair.source_vendor],
                        "source_name": "migration.conf",
                    },
                    "options": {},
                }
                web_export = web_client.post(decision_path, json=web_payload)
                assert web_export.status_code == 200, (pair.pair_id, web_export.get_json())
                assert web_export.get_json()["document"] == exported["document"], pair.pair_id
                import_path = decision_path.removesuffix("/export") + "/import"
                web_import = web_client.post(import_path, json={
                    **web_payload, "document": exported["document"],
                })
                assert web_import.status_code == 200, (pair.pair_id, web_import.get_json())
                assert web_import.get_json() == imported, pair.pair_id
    finally:
        artifacts.close()


def test_ipc_legacy_asa_migration_exports_match_http_for_both_pairs(tmp_path):
    register_builtin_source_reporters()
    asa_text = '''interface GigabitEthernet0/0
 nameif inside
 security-level 100
 ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
 nameif outside
 security-level 0
 ip address 198.51.100.1 255.255.255.248
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1
object network WEB
 host 10.1.0.10
access-list INSIDE_IN extended permit ip any any
access-group INSIDE_IN in interface inside
'''
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    web_client = create_app({
        "TESTING": True, "WEB_MODE": "local", "WORKSPACE_SIGNING_KEY": "d" * 32,
    }).test_client()
    try:
        preview = _call(dispatcher, "asa-preview", "source.preview", {
            "vendor": "cisco_asa", "source_text": asa_text, "source_name": "asa.cfg",
        })["result"]
        web_preview = web_client.post("/api/preview", data={
            "source_vendor": "cisco_asa",
            "file": (io.BytesIO(asa_text.encode("utf-8")), "asa.cfg"),
        }, content_type="multipart/form-data")
        assert web_preview.status_code == 200, web_preview.get_json()
        source = web_preview.get_json()["source_evidence"]

        for index, pair_id in enumerate(("cisco_asa_to_fortigate", "cisco_asa_to_palo_alto")):
            request = {
                "pair_id": pair_id, "source_digest": preview["source_digest"],
                "source_name": "asa.cfg", "options": {},
            }
            review = _task_result(dispatcher, f"review-{index}", "migration.prepare", request)
            assert review["source_digest"] == preview["source_digest"]
            web_prefix = f"/api/migration/{pair_id}"
            web_review = web_client.post(f"{web_prefix}/review", json={"source": source, "options": {}})
            assert web_review.status_code == 200, web_review.get_json()
            preview_result = _task_result(dispatcher, f"commands-{index}", "migration.command.preview", request)
            web_commands = web_client.post(
                f"{web_prefix}/command-preview", json={"source": source, "options": {}},
            )
            assert web_commands.status_code == 200, web_commands.get_json()
            assert preview_result == web_commands.get_json()

            command_file = _task_result(dispatcher, f"command-file-{index}", "migration.export", {
                **request, "action": "commands",
            })
            command_path = tmp_path / f"{pair_id}.txt"
            command_saved = _call(dispatcher, f"command-save-{index}", "artifact.save", {
                "artifact_token": command_file["artifact_token"], "destination": str(command_path),
            })
            web_download = web_client.post(f"{web_prefix}/commands", json={"source": source, "options": {}})
            assert command_saved["ok"] is True and web_download.status_code == 200
            assert command_path.read_bytes() == web_download.data

            bundle_file = _task_result(dispatcher, f"bundle-{index}", "migration.export", {
                **request, "action": "bundle",
            })
            bundle_path = tmp_path / f"{pair_id}.zip"
            bundle_saved = _call(dispatcher, f"bundle-save-{index}", "artifact.save", {
                "artifact_token": bundle_file["artifact_token"], "destination": str(bundle_path),
            })
            web_bundle = web_client.post(f"{web_prefix}/bundle", json={"source": source, "options": {}})
            assert bundle_saved["ok"] is True and web_bundle.status_code == 200
            with zipfile.ZipFile(bundle_path) as ipc_zip, zipfile.ZipFile(io.BytesIO(web_bundle.data)) as web_zip:
                assert set(ipc_zip.namelist()) == set(web_zip.namelist())
                for name in ipc_zip.namelist():
                    if name != "source_inventory.xlsx":
                        assert ipc_zip.read(name) == web_zip.read(name), (pair_id, name)
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_checkpoint_to_palo_alto_review_approval_and_exports_match_http(tmp_path):
    register_builtin_source_reporters()
    test_path = Path(__file__).resolve().parents[1] / "web" / "test_web_checkpoint_to_palo_alto.py"
    source_text = run_path(str(test_path))["_cp_source_text"]()
    options = {"target_vsys": "vsys1", "virtual_router": "default"}
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    web_client = create_app({
        "TESTING": True, "WEB_MODE": "local", "WORKSPACE_SIGNING_KEY": "d" * 32,
    }).test_client()
    try:
        preview = _call(dispatcher, "cp-preview", "source.preview", {
            "vendor": "checkpoint", "source_text": source_text, "source_name": "cp_export.json",
        })["result"]
        source = {"vendor": "checkpoint", "source_text": source_text, "source_name": "cp_export.json"}
        pair_id = "checkpoint_to_palo_alto"
        request = {"pair_id": pair_id, "source_digest": preview["source_digest"],
                   "source_name": "cp_export.json", "options": options}
        review = _task_result(dispatcher, "cp-review", "migration.prepare", request)
        prefix = f"/api/migration/{pair_id}"
        web_review = web_client.post(prefix + "/design/prepare", json={"source": source, "options": options})
        assert web_review.status_code == 200, web_review.get_json()
        assert review["report"]["plan_status"] == web_review.get_json()["report"]["plan_status"]
        selected = [row["key"] for row in review["report"]["items"]
                    if row["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}]
        approval = _task_result(dispatcher, "cp-approve", "migration.approve", {
            **request, "draft": review["draft"], "selected_items": selected,
        })
        web_approval = web_client.post(prefix + "/design/approve", json={
            "source": source, "options": options, "draft": web_review.get_json()["draft"],
            "selected_items": selected,
        })
        assert web_approval.status_code == 200, web_approval.get_json()
        built = _task_result(dispatcher, "cp-build", "migration.build", {
            **request, "approval": approval["approval"],
        })
        web_built = web_client.post(prefix + "/build", json={
            "source": source, "options": options, "approval": web_approval.get_json()["approval"],
        })
        assert web_built.status_code == 200, web_built.get_json()
        assert built["artifact"]["command_sha256"] == web_built.get_json()["artifact"]["command_sha256"]
        preview_result = _task_result(dispatcher, "cp-command-preview", "migration.command.preview", {
            **request, "artifact_token": built["artifact_token"],
        })
        web_preview = web_client.post(prefix + "/command-preview", json={"artifact": web_built.get_json()["artifact"]})
        assert web_preview.status_code == 200, web_preview.get_json()
        assert preview_result["command_sha256"] == web_preview.get_json()["command_sha256"]
        bundle = _task_result(dispatcher, "cp-bundle", "migration.export", {
            **request, "action": "bundle", "artifact_token": built["artifact_token"],
        })
        bundle_path = tmp_path / "checkpoint-to-pan.zip"
        saved = _call(dispatcher, "cp-bundle-save", "artifact.save", {
            "artifact_token": bundle["artifact_token"], "destination": str(bundle_path),
        })
        web_bundle = web_client.post(prefix + "/bundle", json={
            "source": source, "artifact": web_built.get_json()["artifact"],
        })
        assert saved["ok"] is True and web_bundle.status_code == 200
        with zipfile.ZipFile(bundle_path) as ipc_zip, zipfile.ZipFile(io.BytesIO(web_bundle.data)) as web_zip:
            assert set(ipc_zip.namelist()) == set(web_zip.namelist())
            for name in ipc_zip.namelist():
                if name != "source_inventory.xlsx":
                    assert ipc_zip.read(name) == web_zip.read(name)
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_checkpoint_to_fortigate_approval_and_exports_match_http(tmp_path):
    register_builtin_source_reporters()
    test_path = Path(__file__).resolve().parents[1] / "web" / "test_web_checkpoint_to_fortigate.py"
    source_text = run_path(str(test_path))["_cp_source_text"]()
    options = {"target_vdom": "root"}
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    web_client = create_app({
        "TESTING": True, "WEB_MODE": "local", "WORKSPACE_SIGNING_KEY": "e" * 32,
    }).test_client()
    try:
        preview = _call(dispatcher, "cpfg-preview", "source.preview", {
            "vendor": "checkpoint", "source_text": source_text, "source_name": "cp_export.json",
        })["result"]
        source = {"vendor": "checkpoint", "source_text": source_text, "source_name": "cp_export.json"}
        pair_id = "checkpoint_to_fortigate"
        prefix = f"/api/migration/{pair_id}"
        request = {
            "pair_id": pair_id, "source_digest": preview["source_digest"],
            "source_name": "cp_export.json", "options": options,
        }
        review = _task_result(dispatcher, "cpfg-review", "migration.prepare", request)
        web_review = web_client.post(prefix + "/design/prepare", json={"source": source, "options": options})
        assert web_review.status_code == 200, web_review.get_json()
        selected = [row["key"] for row in review["report"]["items"]
                    if row["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}]
        assert selected
        approval = _task_result(dispatcher, "cpfg-approve", "migration.approve", {
            **request, "draft": review["draft"], "selected_items": selected,
        })
        web_approval = web_client.post(prefix + "/design/approve", json={
            "source": source, "options": options, "draft": web_review.get_json()["draft"],
            "selected_items": selected,
        })
        assert web_approval.status_code == 200, web_approval.get_json()
        built = _task_result(dispatcher, "cpfg-build", "migration.build", {
            **request, "approval": approval["approval"],
        })
        web_built = web_client.post(prefix + "/build", json={
            "source": source, "options": options, "approval": web_approval.get_json()["approval"],
        })
        assert web_built.status_code == 200, web_built.get_json()
        assert built["artifact"]["command_sha256"] == web_built.get_json()["artifact"]["command_sha256"]

        ipc_preview = _task_result(dispatcher, "cpfg-command-preview", "migration.command.preview", {
            **request, "artifact_token": built["artifact_token"],
        })
        http_preview = web_client.post(prefix + "/command-preview", json={"artifact": web_built.get_json()["artifact"]})
        assert http_preview.status_code == 200, http_preview.get_json()
        assert ipc_preview["command_sha256"] == http_preview.get_json()["command_sha256"]
        ipc_commands = _task_result(dispatcher, "cpfg-commands", "migration.export", {
            **request, "action": "commands", "artifact_token": built["artifact_token"],
        })
        commands_path = tmp_path / "checkpoint-to-fortigate.conf"
        saved_commands = _call(dispatcher, "cpfg-commands-save", "artifact.save", {
            "artifact_token": ipc_commands["artifact_token"], "destination": str(commands_path),
        })
        http_commands = web_client.post(prefix + "/commands", json={"artifact": web_built.get_json()["artifact"]})
        assert saved_commands["ok"] is True and http_commands.status_code == 200
        assert commands_path.read_bytes() == http_commands.data

        ipc_bundle = _task_result(dispatcher, "cpfg-bundle", "migration.export", {
            **request, "action": "bundle", "artifact_token": built["artifact_token"],
        })
        bundle_path = tmp_path / "checkpoint-to-fortigate.zip"
        saved_bundle = _call(dispatcher, "cpfg-bundle-save", "artifact.save", {
            "artifact_token": ipc_bundle["artifact_token"], "destination": str(bundle_path),
        })
        http_bundle = web_client.post(prefix + "/bundle", json={
            "source": source, "artifact": web_built.get_json()["artifact"],
        })
        assert saved_bundle["ok"] is True and http_bundle.status_code == 200
        with zipfile.ZipFile(bundle_path) as ipc_zip, zipfile.ZipFile(io.BytesIO(http_bundle.data)) as http_zip:
            assert set(ipc_zip.namelist()) == set(http_zip.namelist())
            for name in ipc_zip.namelist():
                if name != "source_inventory.xlsx":
                    assert ipc_zip.read(name) == http_zip.read(name), name
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_fortigate_to_checkpoint_exports_match_http(tmp_path):
    register_builtin_source_reporters()
    source_text = (Path(__file__).resolve().parents[1] / "fixtures" / "fortigate" / "p0_migration_critical.conf").read_text(encoding="utf-8")
    options = {
        "source_vdom": "root", "target_mode": "new", "management_target": "cp-mgmt",
        "management_domain": "Default", "gaia_target": "gw1",
    }
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    web_client = create_app({
        "TESTING": True, "WEB_MODE": "local", "WORKSPACE_SIGNING_KEY": "f" * 32,
    }).test_client()
    try:
        preview = _call(dispatcher, "fgcp-preview", "source.preview", {
            "vendor": "fortigate", "source_text": source_text, "source_name": "source.conf",
        })["result"]
        source = {"vendor": "fortigate", "source_text": source_text, "source_name": "source.conf"}
        pair_id = "fortigate_to_checkpoint"
        prefix = f"/api/migration/{pair_id}"
        request = {
            "pair_id": pair_id, "source_digest": preview["source_digest"],
            "source_name": "source.conf", "options": options,
        }
        review = _task_result(dispatcher, "fgcp-review", "migration.prepare", request)
        web_review = web_client.post(prefix + "/design/prepare", json={"source": source, "options": options})
        assert web_review.status_code == 200, web_review.get_json()
        selected = [row["key"] for row in review["report"]["items"]
                    if row["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}]
        assert selected
        approval = _task_result(dispatcher, "fgcp-approve", "migration.approve", {
            **request, "draft": review["draft"], "selected_items": selected,
        })
        web_approval = web_client.post(prefix + "/design/approve", json={
            "source": source, "options": options, "draft": web_review.get_json()["draft"],
            "selected_items": selected,
        })
        assert web_approval.status_code == 200, web_approval.get_json()
        built = _task_result(dispatcher, "fgcp-build", "migration.build", {
            **request, "approval": approval["approval"],
        })
        web_built = web_client.post(prefix + "/build", json={
            "source": source, "options": options, "approval": web_approval.get_json()["approval"],
        })
        assert web_built.status_code == 200, web_built.get_json()
        artifact = web_built.get_json()["artifact"]
        assert set(built["artifact"]["files"]) == set(artifact["files"])
        assert {
            name: row["sha256"] for name, row in built["artifact"]["files"].items()
        } == {
            name: row["sha256"] for name, row in artifact["files"].items()
        }

        export_actions = ("management-operations", "management-commands", "gaia-config", "bindings")
        for index, action in enumerate(export_actions):
            ipc_export = _task_result(dispatcher, f"fgcp-{action}", "migration.export", {
                **request, "action": action, "artifact_token": built["artifact_token"],
            })
            target = tmp_path / f"fgcp-{index}.txt"
            saved = _call(dispatcher, f"fgcp-save-{index}", "artifact.save", {
                "artifact_token": ipc_export["artifact_token"], "destination": str(target),
            })
            http_export = web_client.post(prefix + f"/{action}", json={"source": source, "artifact": artifact})
            assert saved["ok"] is True and http_export.status_code == 200, (action, http_export.get_json())
            assert target.read_bytes() == http_export.data, action

        ipc_bundle = _task_result(dispatcher, "fgcp-bundle", "migration.export", {
            **request, "action": "bundle", "artifact_token": built["artifact_token"],
        })
        bundle_path = tmp_path / "fortigate-to-checkpoint.zip"
        saved_bundle = _call(dispatcher, "fgcp-bundle-save", "artifact.save", {
            "artifact_token": ipc_bundle["artifact_token"], "destination": str(bundle_path),
        })
        http_bundle = web_client.post(prefix + "/bundle", json={"source": source, "artifact": artifact})
        assert saved_bundle["ok"] is True and http_bundle.status_code == 200
        with zipfile.ZipFile(bundle_path) as ipc_zip, zipfile.ZipFile(io.BytesIO(http_bundle.data)) as http_zip:
            assert set(ipc_zip.namelist()) == set(http_zip.namelist())
            for name in ipc_zip.namelist():
                if name != "source_inventory.xlsx":
                    assert ipc_zip.read(name) == http_zip.read(name), name
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_asa_to_ftd_file_exports_and_bundle_match_http(tmp_path):
    register_builtin_source_reporters()
    fixture = run_path(str(Path(__file__).resolve().parents[1] / "web" / "test_web_cisco_asa_to_cisco_ftd.py"))
    source_text = fixture["ASA_SAMPLE"]
    options = {
        "manager_target": "192.0.2.10", "domain_id": fixture["DOMAIN_ID"],
        "domain_name": "Global", "policy_name": "WEB_ACP", "nat_policy_name": "WEB_NAT",
        "target_mode": "new",
    }
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    web_client = create_app({
        "TESTING": True, "WEB_MODE": "local", "WORKSPACE_SIGNING_KEY": "g" * 32,
    }).test_client()
    try:
        preview = _call(dispatcher, "asaftd-preview", "source.preview", {
            "vendor": "cisco_asa", "source_text": source_text, "source_name": "asa-web-01.cfg",
        })["result"]
        source = {"vendor": "cisco_asa", "source_text": source_text, "source_name": "asa-web-01.cfg"}
        pair_id = "cisco_asa_to_cisco_ftd"
        prefix = f"/api/migration/{pair_id}"
        request = {
            "pair_id": pair_id, "source_digest": preview["source_digest"],
            "source_name": "asa-web-01.cfg", "options": options,
        }
        review = _task_result(dispatcher, "asaftd-review", "migration.prepare", request)
        web_review = web_client.post(prefix + "/design/prepare", json={"source": source, "options": options})
        assert web_review.status_code == 200, web_review.get_json()
        selected = [row["key"] for row in review["report"]["items"]
                    if row["render_disposition"] in {"CREATE", "REUSE"} and not row["blockers"]]
        assert selected
        approval = _task_result(dispatcher, "asaftd-approve", "migration.approve", {
            **request, "draft": review["draft"], "selected_items": selected,
        })
        web_approval = web_client.post(prefix + "/design/approve", json={
            "source": source, "options": options, "draft": web_review.get_json()["draft"],
            "selected_items": selected,
        })
        assert web_approval.status_code == 200, web_approval.get_json()
        built = _task_result(dispatcher, "asaftd-build", "migration.build", {
            **request, "approval": approval["approval"],
        })
        web_built = web_client.post(prefix + "/build", json={
            "source": source, "options": options, "approval": web_approval.get_json()["approval"],
        })
        assert web_built.status_code == 200, web_built.get_json()
        artifact = web_built.get_json()["artifact"]
        assert set(built["artifact"]["files"]) == set(artifact["files"])
        assert {
            name: row["sha256"] for name, row in built["artifact"]["files"].items()
        } == {
            name: row["sha256"] for name, row in artifact["files"].items()
        }
        ipc_preview = _task_result(dispatcher, "asaftd-artifact-preview", "migration.artifact.preview", {
            **request, "artifact_token": built["artifact_token"],
        })
        http_preview = web_client.post(prefix + "/artifact-preview", json={"source": source, "artifact": artifact})
        assert http_preview.status_code == 200, http_preview.get_json()
        assert set(ipc_preview["files"]) == set(http_preview.get_json()["files"])
        for name, row in ipc_preview["files"].items():
            http_row = http_preview.get_json()["files"][name]
            assert row["sha256"] == http_row["sha256"]
            assert row["text"] == http_row["text"]

        for index, action in enumerate(("fmc-operations", "bindings", "fmc-curl", "instructions")):
            ipc_export = _task_result(dispatcher, f"asaftd-{action}", "migration.export", {
                **request, "action": action, "artifact_token": built["artifact_token"],
            })
            path = tmp_path / f"asaftd-{index}.bin"
            saved = _call(dispatcher, f"asaftd-save-{index}", "artifact.save", {
                "artifact_token": ipc_export["artifact_token"], "destination": str(path),
            })
            http_export = web_client.post(prefix + f"/{action}", json={"source": source, "artifact": artifact})
            assert saved["ok"] is True and http_export.status_code == 200, action
            assert path.read_bytes() == http_export.data, action

        ipc_bundle = _task_result(dispatcher, "asaftd-bundle", "migration.export", {
            **request, "action": "bundle", "artifact_token": built["artifact_token"],
        })
        bundle_path = tmp_path / "asa-to-ftd.zip"
        saved_bundle = _call(dispatcher, "asaftd-bundle-save", "artifact.save", {
            "artifact_token": ipc_bundle["artifact_token"], "destination": str(bundle_path),
        })
        http_bundle = web_client.post(prefix + "/bundle", json={"source": source, "artifact": artifact})
        assert saved_bundle["ok"] is True and http_bundle.status_code == 200
        with zipfile.ZipFile(bundle_path) as ipc_zip, zipfile.ZipFile(io.BytesIO(http_bundle.data)) as http_zip:
            assert set(ipc_zip.namelist()) == set(http_zip.namelist())
            for name in ipc_zip.namelist():
                if name != "source_inventory.xlsx":
                    assert ipc_zip.read(name) == http_zip.read(name), name
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_palo_alto_to_ftd_file_exports_and_bundle_match_http(tmp_path):
    register_builtin_source_reporters()
    source_text = (Path(__file__).resolve().parents[1] / "fixtures" / "palo_alto" / "integrated_firewall.xml").read_text(encoding="utf-8")
    options = {
        "manager_target": "192.0.2.10", "domain_id": "e276abec-e0f2-11e3-8169-6d9ed49b625f",
        "domain_name": "Global", "target_mode": "new",
    }
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    web_client = create_app({
        "TESTING": True, "WEB_MODE": "local", "WORKSPACE_SIGNING_KEY": "h" * 32,
    }).test_client()
    try:
        source_name = "integrated_firewall.xml"
        preview = _call(dispatcher, "paf-preview", "source.preview", {
            "vendor": "palo_alto", "source_text": source_text, "source_name": source_name,
        })["result"]
        source = {"vendor": "palo_alto", "source_text": source_text, "source_name": source_name}
        pair_id = "palo_alto_to_cisco_ftd"
        prefix = f"/api/migration/{pair_id}"
        request = {
            "pair_id": pair_id, "source_digest": preview["source_digest"],
            "source_name": source_name, "options": options,
        }
        review = _task_result(dispatcher, "paf-review", "migration.prepare", request)
        web_review = web_client.post(prefix + "/design/prepare", json={"source": source, "options": options})
        assert web_review.status_code == 200, web_review.get_json()
        selected = [row["key"] for row in review["report"]["items"]
                    if row["render_disposition"] in {"CREATE", "REUSE"} and not row["blockers"]]
        assert selected
        approval = _task_result(dispatcher, "paf-approve", "migration.approve", {
            **request, "draft": review["draft"], "selected_items": selected,
        })
        web_approval = web_client.post(prefix + "/design/approve", json={
            "source": source, "options": options, "draft": web_review.get_json()["draft"],
            "selected_items": selected,
        })
        assert web_approval.status_code == 200, web_approval.get_json()
        built = _task_result(dispatcher, "paf-build", "migration.build", {
            **request, "approval": approval["approval"],
        })
        web_built = web_client.post(prefix + "/build", json={
            "source": source, "options": options, "approval": web_approval.get_json()["approval"],
        })
        assert web_built.status_code == 200, web_built.get_json()
        artifact = web_built.get_json()["artifact"]

        for index, action in enumerate(("fmc-operations", "bindings", "fmc-curl", "instructions")):
            ipc_export = _task_result(dispatcher, f"paf-{action}", "migration.export", {
                **request, "action": action, "artifact_token": built["artifact_token"],
            })
            path = tmp_path / f"paf-{index}.bin"
            saved = _call(dispatcher, f"paf-save-{index}", "artifact.save", {
                "artifact_token": ipc_export["artifact_token"], "destination": str(path),
            })
            http_export = web_client.post(prefix + f"/{action}", json={"source": source, "artifact": artifact})
            assert saved["ok"] is True and http_export.status_code == 200, action
            assert path.read_bytes() == http_export.data, action

        ipc_bundle = _task_result(dispatcher, "paf-bundle", "migration.export", {
            **request, "action": "bundle", "artifact_token": built["artifact_token"],
        })
        bundle_path = tmp_path / "pa-to-ftd.zip"
        saved_bundle = _call(dispatcher, "paf-bundle-save", "artifact.save", {
            "artifact_token": ipc_bundle["artifact_token"], "destination": str(bundle_path),
        })
        http_bundle = web_client.post(prefix + "/bundle", json={"source": source, "artifact": artifact})
        assert saved_bundle["ok"] is True and http_bundle.status_code == 200
        with zipfile.ZipFile(bundle_path) as ipc_zip, zipfile.ZipFile(io.BytesIO(http_bundle.data)) as http_zip:
            assert set(ipc_zip.namelist()) == set(http_zip.namelist())
            for name in ipc_zip.namelist():
                if name != "source_inventory.xlsx":
                    assert ipc_zip.read(name) == http_zip.read(name), name
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_palo_alto_to_fortigate_commands_and_bundle_match_http(tmp_path):
    register_builtin_source_reporters()
    fixture = run_path(str(Path(__file__).resolve().parents[1] / "web" / "test_web_palo_alto_to_fortigate.py"))
    source_text = fixture["SOURCE"]
    analysis = source_reporters.get("palo_alto").analyze_source(source_text)
    options = fixture["_mapping_options"](analysis)
    source_name = "source.xml"
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    web_client = create_app({
        "TESTING": True, "WEB_MODE": "local", "WORKSPACE_SIGNING_KEY": "i" * 32,
    }).test_client()
    try:
        preview = _call(dispatcher, "pafg-preview", "source.preview", {
            "vendor": "palo_alto", "source_text": source_text, "source_name": source_name,
        })["result"]
        source = {"vendor": "palo_alto", "source_text": source_text, "source_name": source_name}
        pair_id = "palo_alto_to_fortigate"
        prefix = f"/api/migration/{pair_id}"
        request = {
            "pair_id": pair_id, "source_digest": preview["source_digest"],
            "source_name": source_name, "options": options,
        }
        review = _task_result(dispatcher, "pafg-review", "migration.prepare", request)
        web_review = web_client.post(prefix + "/design/prepare", json={"source": source, "options": options})
        assert web_review.status_code == 200, web_review.get_json()
        selected = [row["key"] for row in review["draft"]["configuration"] if row["family"] == "policy"]
        assert selected
        approval = _task_result(dispatcher, "pafg-approve", "migration.approve", {
            **request, "draft": review["draft"], "selected_items": selected,
        })
        web_approval = web_client.post(prefix + "/design/approve", json={
            "source": source, "options": options, "draft": web_review.get_json()["draft"],
            "selected_items": selected,
        })
        assert web_approval.status_code == 200, web_approval.get_json()
        built = _task_result(dispatcher, "pafg-build", "migration.build", {
            **request, "approval": approval["approval"],
        })
        web_built = web_client.post(prefix + "/build", json={
            "source": source, "options": options, "approval": web_approval.get_json()["approval"],
        })
        assert web_built.status_code == 200, web_built.get_json()
        artifact = web_built.get_json()["artifact"]

        ipc_preview = _task_result(dispatcher, "pafg-command-preview", "migration.command.preview", {
            **request, "artifact_token": built["artifact_token"],
        })
        http_preview = web_client.post(prefix + "/command-preview", json={"artifact": artifact})
        assert http_preview.status_code == 200, http_preview.get_json()
        assert ipc_preview["command_sha256"] == http_preview.get_json()["command_sha256"]
        assert ipc_preview["text"] == http_preview.get_json()["text"]

        ipc_commands = _task_result(dispatcher, "pafg-commands", "migration.export", {
            **request, "action": "commands", "artifact_token": built["artifact_token"],
        })
        commands_path = tmp_path / "palo-alto-to-fortigate.conf"
        saved_commands = _call(dispatcher, "pafg-commands-save", "artifact.save", {
            "artifact_token": ipc_commands["artifact_token"], "destination": str(commands_path),
        })
        http_commands = web_client.post(prefix + "/commands", json={"artifact": artifact})
        assert saved_commands["ok"] is True and http_commands.status_code == 200
        assert commands_path.read_bytes() == http_commands.data

        ipc_bundle = _task_result(dispatcher, "pafg-bundle", "migration.export", {
            **request, "action": "bundle", "artifact_token": built["artifact_token"],
        })
        bundle_path = tmp_path / "palo-alto-to-fortigate.zip"
        saved_bundle = _call(dispatcher, "pafg-bundle-save", "artifact.save", {
            "artifact_token": ipc_bundle["artifact_token"], "destination": str(bundle_path),
        })
        http_bundle = web_client.post(prefix + "/bundle", json={"source": source, "artifact": artifact})
        assert saved_bundle["ok"] is True and http_bundle.status_code == 200
        with zipfile.ZipFile(bundle_path) as ipc_zip, zipfile.ZipFile(io.BytesIO(http_bundle.data)) as http_zip:
            assert set(ipc_zip.namelist()) == set(http_zip.namelist())
            for name in ipc_zip.namelist():
                if name != "source_inventory.xlsx":
                    assert ipc_zip.read(name) == http_zip.read(name), name
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_remaining_migration_artifact_exports_match_http(tmp_path):
    register_builtin_source_reporters()
    root = Path(__file__).resolve().parents[1]
    fortigate = (root / "fixtures" / "fortigate" / "p0_migration_critical.conf").read_text(encoding="utf-8")
    palo_alto = (root / "fixtures" / "palo_alto" / "integrated_firewall.xml").read_text(encoding="utf-8")
    cases = [
        ("fortigate_to_cisco_asa", "fortigate", fortigate, {}, ("commands",)),
        ("fortigate_to_juniper_srx", "fortigate", fortigate,
         {"source_vdom": "root", "target_mode": "standalone"}, ("commands",)),
        ("palo_alto_to_checkpoint", "palo_alto", palo_alto, {},
         ("management-operations", "management-commands", "gaia-config", "bindings")),
        ("palo_alto_to_cisco_asa", "palo_alto", palo_alto, {}, ("commands",)),
        ("palo_alto_to_juniper_srx", "palo_alto", palo_alto, {}, ("commands",)),
    ]
    service = SourceApplicationService(AnalysisCache(max_entries=8), SealedSourceStore(max_entries=8))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    web_client = create_app({
        "TESTING": True, "WEB_MODE": "local", "WORKSPACE_SIGNING_KEY": "j" * 32,
    }).test_client()
    try:
        for index, (pair_id, vendor, source_text, requested_options, export_actions) in enumerate(cases):
            source_name = f"migration-{index}.{'conf' if vendor == 'fortigate' else 'xml'}"
            source = {"vendor": vendor, "source_text": source_text, "source_name": source_name}
            preview = _call(dispatcher, f"rem-preview-{index}", "source.preview", {
                "vendor": vendor, "source_text": source_text, "source_name": source_name,
            })["result"]
            prefix = f"/api/migration/{pair_id}"
            request = {
                "pair_id": pair_id, "source_digest": preview["source_digest"],
                "source_name": source_name, "options": requested_options,
            }
            options = requested_options
            if pair_id == "fortigate_to_juniper_srx":
                proposal = _task_result(dispatcher, "rem-proposals", "migration.proposals", request)
                web_proposal = web_client.post(prefix + "/proposals", json={"source": source, "options": options})
                assert web_proposal.status_code == 200, web_proposal.get_json()
                assert proposal["options"] == web_proposal.get_json()["options"]
                options = proposal["options"]
                request["options"] = options

            review = _task_result(dispatcher, f"rem-review-{index}", "migration.prepare", request)
            web_review = web_client.post(prefix + "/design/prepare", json={"source": source, "options": options})
            assert web_review.status_code == 200, (pair_id, web_review.get_json())
            selected = [row["key"] for row in review["report"]["items"]
                        if row.get("render_disposition") in {"CREATE", "CONFIGURE", "REUSE"}
                        and not row.get("blockers")]
            assert selected, pair_id
            approval = _task_result(dispatcher, f"rem-approve-{index}", "migration.approve", {
                **request, "draft": review["draft"], "selected_items": selected,
            })
            web_approval = web_client.post(prefix + "/design/approve", json={
                "source": source, "options": options, "draft": web_review.get_json()["draft"],
                "selected_items": selected,
            })
            assert web_approval.status_code == 200, (pair_id, web_approval.get_json())
            built = _task_result(dispatcher, f"rem-build-{index}", "migration.build", {
                **request, "approval": approval["approval"],
            })
            web_built = web_client.post(prefix + "/build", json={
                "source": source, "options": options, "approval": web_approval.get_json()["approval"],
            })
            assert web_built.status_code == 200, (pair_id, web_built.get_json())
            artifact = web_built.get_json()["artifact"]

            if export_actions == ("commands",):
                ipc_preview = _task_result(dispatcher, f"rem-command-preview-{index}", "migration.command.preview", {
                    **request, "artifact_token": built["artifact_token"],
                })
                http_preview = web_client.post(prefix + "/command-preview", json={"artifact": artifact})
                assert http_preview.status_code == 200, (pair_id, http_preview.get_json())
                assert ipc_preview["command_sha256"] == http_preview.get_json()["command_sha256"]
                assert ipc_preview["text"] == http_preview.get_json()["text"]
            else:
                ipc_preview = _task_result(dispatcher, f"rem-artifact-preview-{index}", "migration.artifact.preview", {
                    **request, "artifact_token": built["artifact_token"],
                })
                http_preview = web_client.post(prefix + "/artifact-preview", json={
                    "source": source, "artifact": artifact,
                })
                assert http_preview.status_code == 200, (pair_id, http_preview.get_json())
                assert set(ipc_preview["files"]) == set(http_preview.get_json()["files"])
                for name, row in ipc_preview["files"].items():
                    assert row["text"] == http_preview.get_json()["files"][name]["text"], (pair_id, name)

            for action_index, action in enumerate(export_actions):
                ipc_export = _task_result(dispatcher, f"rem-export-{index}-{action_index}", "migration.export", {
                    **request, "action": action, "artifact_token": built["artifact_token"],
                })
                path = tmp_path / f"remaining-{index}-{action_index}.bin"
                saved = _call(dispatcher, f"rem-save-{index}-{action_index}", "artifact.save", {
                    "artifact_token": ipc_export["artifact_token"], "destination": str(path),
                })
                http_export = web_client.post(prefix + f"/{action}", json={"source": source, "artifact": artifact})
                assert saved["ok"] is True and http_export.status_code == 200, (pair_id, action)
                assert path.read_bytes() == http_export.data, (pair_id, action)

            ipc_bundle = _task_result(dispatcher, f"rem-bundle-{index}", "migration.export", {
                **request, "action": "bundle", "artifact_token": built["artifact_token"],
            })
            bundle_path = tmp_path / f"remaining-{index}.zip"
            saved_bundle = _call(dispatcher, f"rem-bundle-save-{index}", "artifact.save", {
                "artifact_token": ipc_bundle["artifact_token"], "destination": str(bundle_path),
            })
            http_bundle = web_client.post(prefix + "/bundle", json={"source": source, "artifact": artifact})
            assert saved_bundle["ok"] is True and http_bundle.status_code == 200, pair_id
            with zipfile.ZipFile(bundle_path) as ipc_zip, zipfile.ZipFile(io.BytesIO(http_bundle.data)) as http_zip:
                assert set(ipc_zip.namelist()) == set(http_zip.namelist()), pair_id
                for name in ipc_zip.namelist():
                    if name != "source_inventory.xlsx":
                        assert ipc_zip.read(name) == http_zip.read(name), (pair_id, name)
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_source_simulators_reuse_cached_analysis_and_report_http_contracts():
    register_builtin_source_reporters()
    config = '''config system interface
    edit "internal"
        set vdom "root"
        set ip 10.10.0.1 255.255.255.0
    next
    edit "wan1"
        set vdom "root"
        set ip 198.51.100.2 255.255.255.248
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 198.51.100.1
        set device "wan1"
    next
end
config firewall policy
    edit 1
        set name "Allow_HTTPS"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
        set nat enable
    next
end
'''
    cache = AnalysisCache(max_entries=2)
    service = SourceApplicationService(cache, SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    try:
        preview = _call(dispatcher, "preview", "source.preview", {
            "vendor": "fortigate", "source_text": config, "source_name": "simulator.conf",
        })["result"]
        source = {"source_vendor": "fortigate", "source_digest": preview["source_digest"]}
        assert {"source.policy_lookup", "source.route_lookup", "source.packet_trace"}.issubset(
            _call(dispatcher, "handshake", "system.handshake", {})["result"]["features"]
        )
        assert "desktop.frontend_api.v1" in _call(
            dispatcher, "frontend-parity", "system.handshake", {},
        )["result"]["features"]

        policy = _task_result(dispatcher, "policy", "source.policy_lookup", {
            **source, "src_iface": "internal", "dst_iface": "wan1", "src_addr": "10.10.0.10",
            "dst_addr": "8.8.8.8", "protocol": "tcp/443",
        })
        route = _task_result(dispatcher, "route", "source.route_lookup", {**source, "dest_ip": "8.8.8.8"})
        trace = _task_result(dispatcher, "trace", "source.packet_trace", {
            **source, "src_ip": "10.10.0.10", "dst_ip": "8.8.8.8", "dst_port": "443", "protocol": "tcp",
        })

        assert policy["success"] is True and policy["matched"] is True
        assert route["success"] is True and route["winner"]["interface"] == "wan1"
        assert trace["success"] is True and trace["vendor"] == "fortigate"
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_process_keeps_stdout_protocol_only():
    import io

    incoming = io.BytesIO(b"\n".join((
        json.dumps({"version": 1, "id": "1", "method": "system.handshake", "params": {}}).encode(),
        json.dumps({"version": 1, "id": "2", "method": "system.shutdown", "params": {}}).encode(),
    )) + b"\n")
    outgoing = io.BytesIO()

    assert run(incoming, outgoing) == 0
    rows = [json.loads(line) for line in outgoing.getvalue().splitlines()]
    assert [row["id"] for row in rows] == ["1", "2"]
    assert rows[0]["result"]["protocol_version"] == 1


def test_desktop_server_ipc_mode_runs_jsonl_without_ready_banner():
    repo_root = Path(__file__).resolve().parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + str(repo_root)
    env["FWMIGRATE_WEB_MODE"] = "local"
    requests = [
        {"version": 1, "id": "hello", "method": "system.handshake", "params": {}},
        {"version": 1, "id": "stop", "method": "system.shutdown", "params": {}},
    ]
    completed = subprocess.run(
        [sys.executable, str(repo_root / "scripts" / "desktop_server.py"), "--ipc-mode"],
        input="".join(json.dumps(row) + "\n" for row in requests),
        text=True,
        capture_output=True,
        env=env,
        cwd=repo_root,
        timeout=10,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    rows = [json.loads(line) for line in completed.stdout.splitlines()]
    assert [row["id"] for row in rows] == ["hello", "stop"]
    assert rows[0]["result"]["protocol_version"] == 1
    assert all(not line.startswith("READY ") for line in completed.stdout.splitlines())


def test_ipc_task_rpc_reports_background_failures_safely():
    cache = AnalysisCache(max_entries=2)
    service = SourceApplicationService(cache, SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    try:
        handshake = _call(dispatcher, "1", "system.handshake", {})["result"]
        assert {"task.start", "task.status", "task.cancel"}.issubset(handshake["features"])
        assert {
            "migration.prepare", "migration.requirements", "migration.approve", "migration.build",
            "migration.decisions.export", "migration.decisions.import", "migration.artifact.preview",
            "migration.command.preview", "migration.decisions.approve", "migration.interfaces.confirm",
            "migration.automation.run", "migration.target-intent.import", "migration.target-intent.export",
            "migration.rules.apply", "migration.mapping.import", "migration.export",
        }.issubset(handshake["features"])

        started = _call(dispatcher, "2", "task.start", {
            "method": "source.preview", "params": {"vendor": "fortigate"},
        })["result"]
        task_id = started["task_id"]
        deadline = time.monotonic() + 1
        status = None
        while time.monotonic() < deadline:
            status = _call(dispatcher, "3", "task.status", {"task_id": task_id})["result"]
            if status["status"] == "FAILED":
                break
            time.sleep(0.01)

        assert status == {
            "task_id": task_id, "status": "FAILED",
            "error": {"code": "task_failed", "message": "Desktop task failed."},
        }
        assert _call(dispatcher, "4", "task.cancel", {"task_id": task_id})["result"] == {"cancelled": False}

        expired_id = _call(dispatcher, "5", "task.start", {
            "method": "source.policy_lookup",
            "params": {"source_vendor": "fortigate", "source_digest": "a" * 64},
        })["result"]["task_id"]
        deadline = time.monotonic() + 1
        expired_status = None
        while time.monotonic() < deadline:
            expired_status = _call(dispatcher, "6", "task.status", {"task_id": expired_id})["result"]
            if expired_status["status"] == "FAILED":
                break
            time.sleep(0.01)
        assert expired_status == {
            "task_id": expired_id, "status": "FAILED",
            "error": {"code": "source_expired", "message": "Source analysis expired; reopen the configuration."},
        }
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_task_run_returns_one_deferred_response_and_keeps_dispatch_responsive():
    register_builtin_source_reporters()
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    from threading import Event

    response_ready = Event()
    responses = []
    try:
        handshake = _call(dispatcher, "handshake", "system.handshake", {})["result"]
        assert "desktop.task_run.v1" in handshake["features"]
        request = json.dumps({
            "version": PROTOCOL_VERSION, "id": "run-1", "method": "task.run",
            "params": {
                "task_id": "client-1", "method": "source.preview",
                "params": {"vendor": "fortigate", "source_text": "config system global\n    set hostname RUN\nend\n"},
            },
        }).encode()

        deferred = dispatcher.dispatch_async(
            request, lambda payload: (responses.append(json.loads(payload)), response_ready.set()),
        )
        assert deferred is None
        assert _call(dispatcher, "still-responsive", "system.handshake", {})["ok"] is True
        assert response_ready.wait(5)
        assert len(responses) == 1
        assert responses[0]["id"] == "run-1" and responses[0]["ok"] is True
        assert responses[0]["result"]["source_digest"]
        assert responses[0]["result"]["source_evidence"]["source_text"]
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_task_run_keeps_dispatch_responsive_during_update_check(monkeypatch):
    from threading import Event

    started = Event()
    release = Event()
    response_ready = Event()
    responses = []

    class BlockingUpdateService:
        def check(self, *, is_local):
            started.set()
            assert release.wait(2)
            return {"success": True, "is_local": is_local}

    monkeypatch.setattr("scripts.desktop_ipc.UpdateApplicationService", BlockingUpdateService)
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    request = json.dumps({
        "version": PROTOCOL_VERSION, "id": "update-run", "method": "task.run",
        "params": {"task_id": "update-client", "method": "update.check", "params": {}},
    }).encode()
    try:
        assert dispatcher.dispatch_async(
            request, lambda payload: (responses.append(json.loads(payload)), response_ready.set()),
        ) is None
        assert started.wait(1)
        assert _call(dispatcher, "handshake-during-update", "system.handshake", {})["ok"] is True
        assert _call(dispatcher, "capabilities-during-update", "system.capabilities", {})["ok"] is True
        assert not response_ready.is_set()

        release.set()
        assert response_ready.wait(2)
        assert responses == [{
            "version": 1, "id": "update-run", "ok": True,
            "result": {"success": True, "is_local": False},
        }]
    finally:
        release.set()
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_large_source_preview_returns_digest_backed_evidence():
    register_builtin_source_reporters()
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=3 * 1024 * 1024), artifacts, service)
    try:
        text = '''config firewall policy
    edit 7
        set name "Large"
        set action accept
    next
end
''' + (" " * (2 * 1024 * 1024))
        preview = _call(dispatcher, "large", "source.preview", {
            "vendor": "fortigate", "source_text": text, "defer_details": True,
        })["result"]
        assert preview["source_digest"]
        assert "source_text" not in preview["source_evidence"]
        assert preview["sections"]["policies"]
        assert "policies" not in preview["deferred_sections"]
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_deferred_fortigate_policies_match_eager_preview():
    register_builtin_source_reporters()
    config = '''config firewall policy
    edit 7
        set name "Allow_HTTPS"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
    next
end
config firewall address
    edit "LAN"
        set subnet 10.10.0.0 255.255.255.0
    next
end
'''
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    try:
        eager = _call(dispatcher, "eager", "source.preview", {
            "vendor": "fortigate", "source_text": config,
        })["result"]
        deferred = _call(dispatcher, "deferred", "source.preview", {
            "vendor": "fortigate", "source_text": config, "defer_details": True,
        })["result"]
        assert deferred["sections"]["policies"] == []
        assert deferred["deferred_sections"]["policies"] == len(eager["sections"]["policies"])
        assert deferred["deferred_sections"]["addresses"] == eager["summary"]["objects"]["addresses"]
        assert deferred["deferred_sections"]["source_inventory"] == eager["summary"]["records"]
        assert deferred["summary"] == eager["summary"]
        for section in ("policies", "addresses", "source_inventory"):
            lazy = _call(dispatcher, f"lazy-{section}", "source.preview_section", {
                "source_vendor": "fortigate", "source_digest": deferred["source_digest"], "section": section,
            })["result"]
            assert lazy["rows"] == eager["sections"][section]
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_source_restore_rebuilds_digest_cache_from_sanitized_evidence():
    register_builtin_source_reporters()
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    try:
        preview = _call(dispatcher, "preview", "source.preview", {
            "vendor": "fortigate", "source_text": "config system global\n    set hostname RESTORE\nend\n",
        })["result"]
        evidence = preview["source_evidence"]
        service.clear()
        restored = _task_result(dispatcher, "restore", "source.restore", {
            "vendor": "fortigate", "source": evidence,
        })
        assert restored == {"source_digest": preview["source_digest"]}

        mismatch = dict(evidence, source_digest="0" * 64)
        started = _call(dispatcher, "restore-mismatch", "task.start", {
            "method": "source.restore", "params": {"vendor": "fortigate", "source": mismatch},
        })["result"]
        deadline = time.monotonic() + 2
        status = None
        while time.monotonic() < deadline:
            status = _call(dispatcher, "restore-mismatch-status", "task.status", {
                "task_id": started["task_id"],
            })["result"]
            if status["status"] == "FAILED":
                break
            time.sleep(0.01)
        assert status["error"]["code"] == "source_mismatch"
    finally:
        shutdown["tasks"].close()
        artifacts.close()


def test_ipc_where_used_digest_path_reuses_cached_request_source():
    register_builtin_source_reporters()
    config = '''config firewall address
    edit "LAN"
        set subnet 10.10.0.0 255.255.255.0
    next
end
'''
    service = SourceApplicationService(AnalysisCache(max_entries=2), SealedSourceStore(max_entries=2))
    artifacts = ArtifactStore()
    dispatcher, shutdown = _build_dispatcher(FileTokenStore(max_bytes=1024), artifacts, service)
    try:
        preview = _call(dispatcher, "preview", "source.preview", {
            "vendor": "fortigate", "source_text": config,
        })["result"]

        def reject_evidence_reanalysis(*_args, **_kwargs):
            raise AssertionError("Digest-backed tool path should reuse the cached RequestSource.")

        service.analyze_evidence = reject_evidence_reanalysis
        result = _task_result(dispatcher, "where-used", "source.where_used", {
            "source_vendor": "fortigate", "source_digest": preview["source_digest"], "query": "10.10.0.0/24",
        })
        assert result["success"] is True
    finally:
        shutdown["tasks"].close()
        artifacts.close()
