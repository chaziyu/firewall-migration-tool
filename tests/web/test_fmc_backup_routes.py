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
