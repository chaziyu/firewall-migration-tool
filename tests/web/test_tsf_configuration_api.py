import io
import time

from openpyxl import load_workbook

from fwmigrate.web import create_app
from tests.support.analysis import make_zip_bytes


def running(address="192.0.2.1", rule="allow", extra=""):
    return f"""<config><devices><entry name="localhost.localdomain">
      <vsys><entry name="vsys1"><address>
        <entry name="server"><ip-netmask>{address}</ip-netmask><future-password>synthetic-secret</future-password></entry>
        {extra}</address><rulebase><security><rules><entry name="{rule}">
        <from><member>trust</member></from><to><member>untrust</member></to>
        <source><member>any</member></source><destination><member>server</member></destination>
        <action>allow</action></entry></rules></security></rulebase></entry></vsys>
      </entry></devices></config>""".encode()


def upload(client, files):
    data = make_zip_bytes(files)
    response = client.post("/api/tsf/upload", data={"file": (io.BytesIO(data), "synthetic.zip")})
    assert response.status_code == 202
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        progress = client.get(f"/api/tsf/progress/{response.json['job_id']}").json
        if progress["status"] == "done":
            return progress["session_id"]
        assert progress["status"] != "error", progress
        time.sleep(0.02)
    raise AssertionError("Indexing timed out")


def test_embedded_configuration_parity_and_owned_comparison(tmp_path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    owner, stranger = app.test_client(), app.test_client()
    original = running()
    a = upload(owner, {"a/running-config.xml": original, "a/mergesp.xml": b"<config/>",
                       "a/show_system_info.txt": b"serial: 1234567890\n"})
    b = upload(owner, {"b/running-config.xml": running("192.0.2.2", "new-rule"),
                       "b/show_system_info.txt": b"serial: 1234567890\n"})
    catalog = owner.get(f"/api/tsf/configuration?session_id={a}")
    assert catalog.status_code == 200
    assert [c["path"] for c in catalog.json["candidates"]] == ["a/running-config.xml"]
    assert catalog.json["excluded"] == ["a/mergesp.xml"]
    payload = {"session_id": a, "path": "a/running-config.xml"}
    opened = owner.post("/api/tsf/configuration/open", json=payload)
    assert opened.status_code == 200, opened.json
    assert "synthetic-secret" not in str(opened.json)
    manual = owner.post("/api/preview", data={"source_vendor": "palo_alto", "defer_details": "true",
        "file": (io.BytesIO(original), "running-config.xml")})
    assert manual.status_code == 200, manual.json
    for key in ("summary", "sections", "deferred_sections", "source_digest"):
        assert opened.json.get(key) == manual.json.get(key)
    evidence = opened.json["source_evidence"]
    base = {"source_vendor": "palo_alto", "source_evidence": evidence,
            "source_digest": opened.json["source_digest"], "evidence_id": opened.json["evidence_id"]}
    # The normal source endpoints use the returned evidence for deferred sections and exports.
    section = owner.post("/api/preview/section", json={**base, "section": "addresses"})
    assert section.status_code == 200, section.json
    workbooks = [owner.post("/api/extract/excel", json={**base, "excel_profile": "full"}),
                 owner.post("/api/extract/excel", data={"source_vendor": "palo_alto", "excel_profile": "full",
                     "file": (io.BytesIO(original), "running-config.xml")})]
    assert all(response.status_code == 200 for response in workbooks)
    books = [load_workbook(io.BytesIO(response.data), read_only=True) for response in workbooks]
    assert books[0].sheetnames == books[1].sheetnames
    def normalize_rows(sheet):
        return [
            row[:2] + ("<timestamp>",) + row[3:] if len(row) > 2 and row[1] == "Generated UTC" else row
            for row in sheet.values
        ]
    assert [normalize_rows(sheet) for sheet in books[0]] == [normalize_rows(sheet) for sheet in books[1]]
    for book in books:
        book.close()
    compare = {**payload, "comparison_session_id": b, "comparison_path": "b/running-config.xml"}
    result = owner.post("/api/tsf/configuration/compare", json=compare)
    assert result.status_code == 200, result.json
    assert result.json["identity"] == "same"
    assert result.json["result"]["summary"]["modified"] >= 1
    assert result.json["result"]["summary"]["added"] >= 1
    assert result.json["result"]["summary"]["removed"] >= 1
    assert "synthetic-secret" not in str(result.json)
    assert stranger.post("/api/tsf/configuration/compare", json=compare).status_code == 403
    assert stranger.get(f"/api/tsf/configuration?session_id={a}").status_code == 403
    assert owner.delete(f"/api/tsf/session/{b}").status_code == 200
    assert owner.post("/api/tsf/configuration/compare", json=compare).status_code == 404
    assert owner.delete(f"/api/tsf/session/{a}").status_code == 200
    assert not list(tmp_path.iterdir())


def test_ambiguous_candidates_and_identity(tmp_path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    client = app.test_client()
    a = upload(client, {"one/running-config.xml": running(), "two/running-config.xml": running(),
                        "show_system_info.txt": b"serial: 1234567890\n", "mergesp.xml": b"<config/>",
                        "bad/running-config.xml": b"<not-config/>"})
    b = upload(client, {"running-config.xml": running(), "show_system_info.txt": b"serial: 9876543210\n"})
    c = upload(client, {"running-config.xml": running(), "show_system_info.txt": b"serial: 1111111111\n"})
    catalog = client.get(f"/api/tsf/configuration?session_id={a}").json
    assert len(catalog["candidates"]) == 3
    assert not next(c for c in catalog["candidates"] if c["path"].startswith("bad/"))["eligible"]
    for path in ("mergesp.xml", "../running-config.xml", "bad/running-config.xml", ""):
        assert client.post("/api/tsf/configuration/open", json={"session_id": a, "path": path}).status_code == 400
    compare = {"session_id": a, "path": "one/running-config.xml",
               "comparison_session_id": b, "comparison_path": "running-config.xml"}
    assert client.post("/api/tsf/configuration/compare", json=compare).json["identity"] == "unverified"
    compare.update(session_id=b, path="running-config.xml", comparison_session_id=c)
    assert client.post("/api/tsf/configuration/compare", json=compare).json["identity"] == "different"
    for sid in (a, b, c):
        assert client.delete(f"/api/tsf/session/{sid}").status_code == 200
    assert not list(tmp_path.iterdir())
