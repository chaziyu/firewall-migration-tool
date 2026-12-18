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



def test_fmc_backup_select_preview_export_and_session_isolation(tmp_path):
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
    prefix = "var/opt/CSCOpx/files/vms/archive/devfiles/1/PRIMARY/RUNNING/2/"
    package = gzip.compress(tar([("deployment.db", database.read_bytes())]))
    inner = gzip.compress(tar([
        (prefix + "assoc/policy_deployment.tgz", package),
        (prefix + "config", b"hostname test-fw\ninterface GigabitEthernet0/0\n nameif inside\n"),
    ]))
    raw = tar([("var/tmp/backupSynthetic/0/vms/filebackup.tar.gz", inner)])
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    other = app.test_client()
    try:
        result = client.post("/api/fmc-backup/upload", data=raw, content_type="application/octet-stream")
        assert result.status_code == 200
        catalog = result.get_json()
        assert catalog["revisions"][0]["cli_candidates"] == [prefix + "config"]
        token = catalog["backup_id"]
        selection = {"backup_id": token, "archive_id": "1", "revision": "2", "cli_member": prefix + "config"}
        assert other.post("/api/fmc-backup/select", json=selection).status_code == 400
        response = client.post("/api/fmc-backup/select", json=selection)
        assert response.status_code == 200
        preview = response.get_json()
        assert preview["source_evidence"]["format"] == "fmc-backup-session-v1"
        assert preview["source_evidence"]["source_text"] == ""
        assert preview["summary"]["objects"]["addresses"] == 1
        assert app.extensions["fmc_backup_workspace"]._directory is None
        assert client.post("/api/fmc-backup/section", json={"backup_id": token, "section": "policies"}).status_code == 200
        assert other.post("/api/fmc-backup/section", json={"backup_id": token, "section": "policies"}).status_code == 400
        workbook = client.post("/api/fmc-backup/excel", json={"backup_id": token, "excel_profile": "fast"})
        assert workbook.status_code == 200
        assert workbook.data.startswith(b"PK")
        workbook.close()
        assert client.delete(f"/api/fmc-backup/{token}").status_code == 200
        assert client.post("/api/fmc-backup/section", json={"backup_id": token, "section": "policies"}).status_code == 400
    finally:
        app.extensions["fmc_backup_workspace"].clear()
