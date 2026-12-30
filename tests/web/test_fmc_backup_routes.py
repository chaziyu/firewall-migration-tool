from fwmigrate.web import create_app


def test_fmc_backup_upload_rejects_hosted_mode():
    client = create_app({"TESTING": True, "WEB_MODE": "public"}).test_client()
    response = client.post("/api/fmc-backup/upload", data=b"not an archive",
                           content_type="application/octet-stream")
    assert response.status_code in {400, 401, 403}


def test_fmc_backup_rejects_invalid_input_and_token():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    response = client.post("/api/fmc-backup/upload", data=b"not an archive",
                           content_type="application/octet-stream")
    assert response.status_code == 400
    response = client.post("/api/fmc-backup/select", json={
        "backup_id": "invalid", "archive_id": "1", "revision": "2",
    })
    assert response.status_code == 400
    assert client.post("/api/session/reset").status_code == 200



def test_fmc_backup_select_preview_export_and_session_isolation(tmp_path, monkeypatch):
    import gzip
    import io
    import json
    import sqlite3
    import tarfile

    def tar(entries):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            for name, data in entries:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        return buffer.getvalue()

    database = tmp_path / "deployment.db"
    with sqlite3.connect(database) as connection:
        for table in ("objects", "policies"):
            connection.execute(f"CREATE TABLE {table}(uuid TEXT, name TEXT, type TEXT, data TEXT)")
        uid = "11111111-1111-4111-8111-111111111111"
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            uid, "test-object", "NetworkObject",
            json.dumps({"uuid": uid, "name": "test-object", "isGroup": "false", "ip": ["192.0.2.1"]}),
        ))
        rule_id = "22222222-2222-4222-8222-222222222222"
        policy_id = "33333333-3333-4333-8333-333333333333"
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            rule_id, "test-rule", "FirewallRule",
            json.dumps({"uuid": rule_id, "id": 7, "name": "test-rule", "action": "ALLOW",
                        "disabled": "false", "sourceNetworks": {"objects": [uid, "44444444-4444-4444-8444-444444444444"], "literals": []}}),
        ))
        connection.execute("INSERT INTO policies VALUES (?, ?, ?, ?)", (
            policy_id, "test-policy", "FirewallPolicy",
            json.dumps({"uuid": policy_id, "name": "test-policy", "ruleSets": [{"name": "Rules", "rules": [rule_id]}]}),
        ))
        url_id = "55555555-5555-4555-8555-555555555555"
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            url_id, "large-url", "URLObject",
            json.dumps({"uuid": url_id, "name": "large-url", "isGroup": False,
                        "url": [f"host{i}.example.test/path/to/resource" for i in range(1200)]}),
        ))
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            "66666666-6666-4666-8666-666666666666", "unassigned", "FirewallRule",
            json.dumps({"uuid": "66666666-6666-4666-8666-666666666666",
                        "name": "unassigned", "action": "ALLOW", "urls": {"objects": [url_id]}}),
        ))
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            "unsupported", "unsupported", "SensitiveUnknownType",
            json.dumps({"password": "synthetic-secret-marker"}),
        ))
    prefix = "var/opt/CSCOpx/files/vms/archive/devfiles/1/PRIMARY/RUNNING/2/"
    package = gzip.compress(tar([("deployment.db", database.read_bytes())]))
    inner = gzip.compress(tar([
        (prefix + "assoc/policy_deployment.tgz", package),
        (prefix + "config", b"hostname test-fw\ninterface GigabitEthernet0/0\n nameif inside\n"
         b"access-list example advanced permit ip any any rule-id 7\n"
         b"access-group example global\naccess-list example extended permit ip any any\n"
         b"policy-map GLOBAL\n class DEFAULT\n  inspect sip\n"
         b"class-map DEFAULT\n match default-inspection-traffic\nservice-policy GLOBAL global\n"),
    ]))
    raw = tar([("var/tmp/backupSynthetic/0/vms/filebackup.tar.gz", inner)])
    from fwmigrate.application.source.cisco_ftd.fmc.backup.acceptance import check_backup

    backup = tmp_path / "synthetic.tar"
    backup.write_bytes(raw)
    acceptance = check_backup(backup, "1", "2", cli_member=prefix + "config",
                              expected_groups=1, expected_revisions=1)
    assert acceptance["status"] == "STRUCTURAL_CHECK_PASSED", {
        "failed_checks": [key for key, passed in acceptance["checks"].items() if not passed],
        "workbook_rows": acceptance["workbook_rows"],
    }
    assert acceptance["semantic_acceptance"] == "NOT_VERIFIED"
    assert acceptance["workbook_rows"]["Access Control Rules"] == {"expected": 1, "actual": 1}
    assert acceptance["workbook_rows"]["NAT Rules"] == {"expected": 0, "actual": 0}
    assert acceptance["deployment_accounting"]["objects"]["type_counts"]["Other"] == 1
    assert "synthetic-secret-marker" not in json.dumps(acceptance)
    assert "192.0.2.1" not in json.dumps(acceptance)
    assert "SensitiveUnknownType" not in json.dumps(acceptance)
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    other = app.test_client()
    try:
        result = client.post("/api/fmc-backup/upload", data=raw, content_type="application/octet-stream")
        assert result.status_code == 200
        first = client.post("/api/fmc-backup/upload", data=raw[:128], content_type="application/octet-stream",
                            headers={"X-FMC-Total": str(len(raw)), "X-FMC-Offset": "0"}).get_json()
        assert first["next_offset"] == 128 and "backup_id" not in first
        headers = {"X-FMC-Total": str(len(raw)), "X-FMC-Offset": "128", "X-FMC-Upload": first["upload_id"]}
        def finish(session, values):
            return session.post("/api/fmc-backup/upload", data=raw[128:],
                                content_type="application/octet-stream", headers=values)
        assert finish(other, headers).status_code == 400
        assert finish(client, {**headers, "X-FMC-Offset": "127"}).status_code == 400
        result = finish(client, headers)
        assert result.status_code == 200 and finish(client, headers).status_code == 400
        catalog = result.get_json()
        assert catalog["revisions"][0]["cli_candidates"] == [prefix + "config"]
        assert catalog["revisions"][0]["hostname_candidate"] == "test-fw"
        assert catalog["revisions"][0]["profile_status"] == "INDEXED"
        assert catalog["revisions"][0]["profile_scope"] == "CATALOG_ONLY"
        assert "source_objects" not in catalog["revisions"][0]
        assert "source_rules" not in catalog["revisions"][0]
        assert "mapped_rules" not in catalog["revisions"][0]
        token = catalog["backup_id"]
        selection = {"backup_id": token, "archive_id": "1", "revision": "2", "cli_member": prefix + "config"}
        assert other.post("/api/fmc-backup/select", json=selection).status_code == 400
        response = client.post("/api/fmc-backup/select", json=selection)
        assert response.status_code == 200
        preview = response.get_json()
        assert preview["source_evidence"]["format"] == "fmc-backup-session-v1"
        assert preview["source_evidence"]["source_text"] == ""
        assert preview["summary"]["objects"]["addresses"] == 1
        assert preview["sections"]["addresses"] == []
        assert preview["deferred_sections"]["addresses"] == 1
        assert app.extensions["fmc_backup_workspace"]._directory is not None
        revision_token = preview["source_evidence"]["backup_revision_token"]
        search_request = {"source_vendor": "cisco_ftd", "source": preview["source_evidence"], "query": "192.0.2.1"}
        search = client.post("/api/source/where-used", json=search_request)
        assert search.status_code == 200
        assert {row["name"] for row in search.get_json()["categories"][0]["rows"]} == {"test-object", "test-rule"}
        index = app.extensions["fmc_backup_workspace"]._search_index
        assert index is not None
        assert client.post("/api/source/where-used", json=search_request).status_code == 200
        assert app.extensions["fmc_backup_workspace"]._search_index is index
        assert other.post("/api/source/where-used", json=search_request).status_code == 400
        assert client.post("/api/source/where-used", json={
            **search_request, "source": {**preview["source_evidence"], "backup_revision_token": "stale"},
        }).status_code == 400
        # The browser Flask configuration uses the same local search contract.
        browser_app = create_app({"TESTING": True, "WEB_MODE": "public", "BROWSER_RUNTIME": True})
        browser = browser_app.test_client()
        try:
            browser_catalog = browser.post("/api/fmc-backup/upload", data=raw,
                                           content_type="application/octet-stream").get_json()
            browser_selection = browser.post("/api/fmc-backup/select", json={
                **selection, "backup_id": browser_catalog["backup_id"],
            })
            assert browser_selection.status_code == 200
            browser_search = browser.post("/api/source/where-used", json={
                **search_request, "source": browser_selection.get_json()["source_evidence"],
            })
            assert browser_search.status_code == 200
            assert browser_search.get_json() == search.get_json()
        finally:
            workspace = browser_app.extensions.get("fmc_backup_workspace")
            if workspace:
                workspace.clear()
        diagnostic_request = {"backup_id": token, "backup_revision_token": revision_token}
        overview = client.post("/api/fmc-backup/overview", json=diagnostic_request)
        audit = client.post("/api/fmc-backup/audit", json=diagnostic_request)
        assert overview.status_code == audit.status_code == 200
        assert overview.get_json()["vendor"] == audit.get_json()["vendor"] == "cisco_ftd"
        assert overview.get_json()["exposure"] == audit.get_json()["exposure"]
        assert "quick_audit" in audit.get_json()
        for endpoint in ("overview", "audit"):
            assert other.post(f"/api/fmc-backup/{endpoint}", json=diagnostic_request).status_code == 400
            assert client.post(f"/api/fmc-backup/{endpoint}", json={
                **diagnostic_request, "backup_revision_token": "stale"
            }).status_code == 400
        addr_sec = client.post("/api/fmc-backup/section", json={"backup_id": token, "backup_revision_token": revision_token, "section": "addresses"})
        assert addr_sec.status_code == 200 and len(addr_sec.get_json()["rows"]) == 1
        paged = client.post("/api/fmc-backup/section", json={
            "backup_id": token, "backup_revision_token": revision_token, "section": "addresses",
            "page": {"offset": 0, "limit": 1},
        })
        assert paged.status_code == 200
        assert paged.get_json()["rows"] == addr_sec.get_json()["rows"]
        assert paged.get_json()["next_offset"] is None
        from fwmigrate.vendors.cisco_ftd.web_report import objects as web_report

        original_reconcile = web_report.reconcile_named_records
        keys = []

        def track_reconcile(rows, **kwargs):
            keys.append(kwargs["key_fn"])
            return original_reconcile(rows, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(web_report, "reconcile_named_records", track_reconcile)
            group_sec = client.post("/api/fmc-backup/section", json={
                "backup_id": token, "backup_revision_token": revision_token, "section": "address_groups",
            })
            assert group_sec.status_code == 200
            assert keys == [web_report.group_reconcile_key]
            keys.clear()
            addr_sec = client.post("/api/fmc-backup/section", json={
                "backup_id": token, "backup_revision_token": revision_token, "section": "addresses",
            })
            assert addr_sec.status_code == 200
            assert keys == [web_report.address_reconcile_key]
        section = client.post("/api/fmc-backup/section", json={"backup_id": token, "backup_revision_token": revision_token, "section": "policies"})
        assert section.status_code == 200
        assert section.get_json()["rows"][0]["destination_addresses"] == ["Unknown"]
        assert section.get_json()["rows"][0]["native_rule_id"] == 7
        assert section.get_json()["rows"][0]["acl_evidence"]["lines"] == [4]
        assert section.get_json()["rows"][0]["acl_evidence"]["acl_bindings"][0]["scope"] == "global"
        acl_section = client.post("/api/fmc-backup/section", json={
            "backup_id": token, "backup_revision_token": revision_token, "section": "archived_acl_evidence"})
        assert [row["status"] for row in acl_section.get_json()["rows"]] == ["ID_CANDIDATE", "NO_RULE_ID", "UNASSIGNED"]
        system = client.post("/api/fmc-backup/section", json={
            "backup_id": token, "backup_revision_token": revision_token, "section": "system_settings"})
        assert any(row.get("policy_map_evidence", {}).get("target_status") == "OBSERVED"
                   for row in system.get_json()["rows"])
        assert "lina_acl_rows" not in preview["source_metadata"]
        assert preview["deferred_sections"]["unresolved_references"] == 1
        section_request = {"backup_id": token, "backup_revision_token": revision_token, "section": "unresolved_references"}
        findings = client.post("/api/fmc-backup/section", json=section_request)
        assert findings.status_code == 200
        assert findings.get_json()["rows"][0]["reference"] == "44444444-4444-4444-8444-444444444444"
        assert findings.get_json()["rows"][0]["resolution_label"] == "Missing from source"
        assert other.post("/api/fmc-backup/section", json=section_request).status_code == 400
        assert client.post("/api/fmc-backup/section", json={**section_request, "section": "unknown"}).status_code == 400
        from fwmigrate.vendors.cisco_ftd.web_report import BACKUP_DETAIL_SECTIONS
        for name in ("generated_objects", *BACKUP_DETAIL_SECTIONS):
            response = client.post("/api/fmc-backup/section", json={**section_request, "section": name})
            assert response.status_code == 200 and isinstance(response.get_json()["rows"], list)
            assert len(response.get_json()["rows"]) == preview["deferred_sections"].get(name, 0)
        assert other.post("/api/fmc-backup/section", json={"backup_id": token, "backup_revision_token": revision_token, "section": "policies"}).status_code == 400
        workbook = client.post("/api/fmc-backup/excel", json={"backup_id": token, "backup_revision_token": revision_token, "excel_profile": "fast"})
        assert workbook.status_code == 200
        assert workbook.data.startswith(b"PK")
        from openpyxl import load_workbook

        book = load_workbook(io.BytesIO(workbook.data), read_only=True, data_only=True)
        try:
            values = list(book["Access Control Rules"].iter_rows(min_row=3, values_only=True))
            assert len(values) == 2
            assert values[1][values[0].index("Destination Networks")] == "Unknown"
        finally:
            book.close()
            workbook.close()
        second = client.post("/api/fmc-backup/select", json={**selection, "cli_member": ""})
        assert second.status_code == 200
        assert second.get_json()["source_evidence"]["backup_revision_token"] != revision_token
        assert client.post("/api/fmc-backup/section", json={"backup_id": token, "backup_revision_token": revision_token, "section": "policies"}).status_code == 400
        assert client.delete(f"/api/fmc-backup/{token}").status_code == 200
        assert app.extensions["fmc_backup_workspace"]._directory is None
        assert client.post("/api/fmc-backup/section", json={"backup_id": token, "backup_revision_token": revision_token, "section": "policies"}).status_code == 400
    finally:
        app.extensions["fmc_backup_workspace"].clear()


def test_ra_vpn_relationships_serialize_reference_models_to_json():
    from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
    from fwmigrate.vendors.cisco_ftd.model import (
        CiscoFTDConfig,
        CiscoFTDGroupPolicy,
        CiscoFTDRAVPNConnectionProfile,
        CiscoFTDRAVPNPolicy,
        CiscoFTDReference,
    )
    from fwmigrate.vendors.cisco_ftd.source_analysis import FTDSourceResult
    from fwmigrate.vendors.cisco_ftd.source_inventory import build_ftd_source_inventory
    from fwmigrate.vendors.cisco_ftd.validation import validate_ftd_config
    from fwmigrate.vendors.cisco_ftd.web_report import build_ftd_preview

    config = CiscoFTDConfig(
        source_plane="fmc-backup",
        ra_vpn_policies=[
            CiscoFTDRAVPNPolicy(
                source_id="1",
                name="ra-pol",
                source_plane="fmc-backup-vms",
                connection_profiles=[CiscoFTDReference(source_id="2", name="cp-1")],
            )
        ],
        ra_vpn_connection_profiles=[
            CiscoFTDRAVPNConnectionProfile(
                source_id="2",
                name="cp-1",
                source_plane="fmc-backup-vms",
                parent_policy_id="1",
                default_group_policy=CiscoFTDReference(source_id="3", name="gp-1"),
                address_pools=[CiscoFTDReference(source_id="4", name="pool-1")],
            )
        ],
        group_policies=[CiscoFTDGroupPolicy(source_id="3", name="gp-1", source_plane="fmc-backup-vms")],
    )
    derived = build_ftd_derived_views(config)
    result = FTDSourceResult(
        config, [], build_ftd_source_inventory(config), [], derived, validate_ftd_config(config, derived)
    )
    preview = build_ftd_preview(result, defer_details=True)
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    with app.app_context():
        response = app.json.response(preview)
    payload = response.get_json()
    cp_rel = next(item for item in payload["ra_vpn_relationships"] if item["kind"] == "connection-profile")
    assert cp_rel["default_group_policy"] == {"source_id": "3", "name": "gp-1", "source_attributes": {}}
    assert cp_rel["address_pools"] == [{"source_id": "4", "name": "pool-1", "source_attributes": {}}]


def test_fmc_backup_select_logs_unexpected_exception_without_leaking_details(caplog, monkeypatch):
    import logging

    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    def boom(*_args, **_kwargs):
        raise RuntimeError("sensitive-internal-detail")

    monkeypatch.setattr(app.extensions["fmc_backup_workspace"], "select", boom)
    with caplog.at_level(logging.ERROR, logger="fwmigrate.web_api.fmc_backup"):
        response = client.post(
            "/api/fmc-backup/select",
            json={"backup_id": "tok", "archive_id": "1", "revision": "2"},
        )
    assert response.status_code == 500
    body = response.get_json()
    assert body == {"success": False, "error": "FMC backup processing failed."}
    assert "sensitive-internal-detail" not in response.get_data(as_text=True)
    assert "sensitive-internal-detail" not in caplog.text
    assert any("FMC backup request failed on /api/fmc-backup/select" in rec.message for rec in caplog.records)


def test_deferred_section_build_skips_unrelated_sections(monkeypatch):
    from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
    from fwmigrate.vendors.cisco_ftd.model import CiscoFTDConfig, CiscoFTDNetworkAddress
    from fwmigrate.vendors.cisco_ftd.source_analysis import FTDSourceResult
    from fwmigrate.vendors.cisco_ftd.source_inventory import build_ftd_source_inventory
    from fwmigrate.vendors.cisco_ftd.validation import validate_ftd_config
    from fwmigrate.vendors.cisco_ftd import web_report
    from fwmigrate.vendors.cisco_ftd.web_report import builder

    config = CiscoFTDConfig(
        source_plane="fmc-backup",
        network_addresses=[
            CiscoFTDNetworkAddress(source_id="1", name="Host_1", address_type="Host", value="10.0.0.1", source_plane="fmc-backup")
        ],
    )
    derived = build_ftd_derived_views(config)
    result = FTDSourceResult(config, [], build_ftd_source_inventory(config), [], derived, validate_ftd_config(config, derived))

    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("Unrelated interface reconciliation should not run for deferred section")

    monkeypatch.setattr(builder, "build_reconciled_interfaces", fail_if_called)
    addr_payload = web_report.build_ftd_preview(result, detail_section="addresses")
    assert len(addr_payload["rows"]) == 1
    pol_payload = web_report.build_ftd_preview(result, detail_section="policies")
    assert pol_payload["rows"] == []



def test_fmc_operation_owner_and_native_route_security():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    other = app.test_client()
    token = client.post("/api/fmc-backup/operation").get_json()["operation_id"]
    url = "/api/fmc-backup/operation/" + token
    assert client.get(url).get_json()["stage"] == "starting"
    assert other.get(url).status_code == 400
    assert other.delete(url).status_code == 200
    assert client.get(url).status_code == 200
    assert client.post("/api/fmc-backup/open-local", json={"file_token": "a" * 32}).status_code == 403
    assert client.delete(url).status_code == 200
    assert client.get(url).status_code == 400



def test_native_fmc_registration_to_workspace_without_archive_copy(tmp_path):
    import gzip
    import io
    import tarfile
    import threading

    from werkzeug.test import Client
    from werkzeug.wrappers import Response

    from scripts.desktop_runtime.file_store import _DesktopOpenFileStore
    from scripts.desktop_runtime.middleware import _LazyFlaskWSGI

    def tar(entries):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            for name, data in entries:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        return buffer.getvalue()

    path = tmp_path / "synthetic.tar"
    content = tar([("var/tmp/synthetic/0/vms/filebackup.tar.gz", gzip.compress(tar([
        ("var/opt/CSCOpx/files/vms/archive/devfiles/1/PRIMARY/RUNNING/2/config",
         b"hostname synthetic\ninterface Ethernet1/1\n"),
    ])))])
    path.write_bytes(content)
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    ready = threading.Event()
    ready.set()
    secret = "a" * 64
    store = _DesktopOpenFileStore()
    middleware = _LazyFlaskWSGI(tmp_path, ready, {"app": app}, open_file_store=store,
                                desktop_token=secret, require_desktop_token=True)
    client = Client(middleware, Response)
    headers = {"X-Desktop-Token": secret}
    native_headers = {**headers, "X-Desktop-Native-Token": secret}
    origin_headers = {**headers, "Origin": "http://127.0.0.1:5000"}
    options = {"base_url": "http://127.0.0.1:5000", "environ_overrides": {"REMOTE_ADDR": "127.0.0.1"}}
    register = "/_desktop_open/register-fmc"
    assert client.post(register, json={"path": str(path)}, headers=headers, **options).status_code == 403
    assert client.post(register, json={"path": str(path)}, headers={
        **native_headers, "Origin": "http://127.0.0.1:5000",
    }, **options).status_code == 403
    token = client.post(register, json={"path": str(path)}, headers=native_headers, **options).get_json()["token"]
    assert client.get("/_desktop_open/" + token, headers=headers, **options).status_code == 404
    response = client.post("/api/fmc-backup/open-local", json={"file_token": token},
                           headers=origin_headers, **options)
    assert response.status_code == 200, response.get_json()
    catalog = response.get_json()
    assert catalog["archive_groups"] == 1
    workspace = app.extensions["fmc_backup_workspace"]
    try:
        assert workspace._path == path.resolve()
        assert workspace._directory is None
        assert client.post("/api/fmc-backup/open-local", json={"file_token": token},
                           headers=origin_headers, **options).status_code == 400
        client.delete("/api/fmc-backup/" + catalog["backup_id"], headers=origin_headers, **options)
        assert workspace._directory is None
        assert path.read_bytes() == content
    finally:
        workspace.clear()

def test_browser_fmc_workspace_deferred_until_first_fmc_request():
    app = create_app({"TESTING": True, "WEB_MODE": "public", "BROWSER_RUNTIME": True})
    client = app.test_client()
    assert client.get("/api/capabilities").json["fmc_backup_enabled"] is True
    assert "fmc_backup_workspace" not in app.extensions
    response = client.post("/api/fmc-backup/operation")
    assert response.status_code == 200
    workspace = app.extensions["fmc_backup_workspace"]
    assert client.delete("/api/fmc-backup/operation/" + response.json["operation_id"]).status_code == 200
    assert app.extensions["fmc_backup_workspace"] is workspace
    workspace.clear()
