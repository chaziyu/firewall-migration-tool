import base64
import io
import re
import zlib

from docx import Document
from openpyxl import load_workbook
import pytest

from fwmigrate.web import create_app
from tests.web.test_tsf_configuration_api import upload


def pdf_streams(data):
    decoded = []
    for raw in re.findall(rb"stream\r?\n(.*?)endstream", data, re.S):
        try:
            if raw.endswith(b"~>"):
                raw = base64.a85decode(raw, adobe=True)
            decoded.append(zlib.decompress(raw))
        except (ValueError, zlib.error):
            decoded.append(raw)
    return b"\n".join(decoded)


def test_tac_exports_verify_source_mask_and_preserve_limits(tmp_path):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    client, other = app.test_client(), app.test_client()
    source = (b"2026-12-04 12:00:00 connection timed out\n"
              b"password=synthetic-password\n"
              b"<private-key>\nsynthetic-key-content\n</private-key>\n"
              b"-----BEGIN PRIVATE KEY-----\nsynthetic-pem-content\n-----END PRIVATE KEY-----\n"
              b'{"access_token": "synthetic-token"}\n'
              b"2026-12-04 11:00:00 no route found\n"
              b'<entry name="password">\nsynthetic-xml-attribute-content\n</entry>\n')
    sid = upload(client, {"show_log_system.txt": source,
                          "show_system_info.txt": b"hostname: synthetic-fw\nmodel: PA-TEST\nserial: 1234567890\n"})
    payload = {"session_id": sid, "description": "Synthetic incident",
               "findings": "=SUM(1,2)", "steps": "Review selected lines",
               "start": "2026-12-04T10:00", "end": "2026-12-04T13:00",
               "evidence": [{"file": "show_log_system.txt", "line": 1, "end_line": 13,
                             "text": "client-forged-evidence"}]}
    assert other.post("/api/tsf/tac/export", json=payload).status_code == 403
    for fmt in ("text", "excel", "word", "pdf"):
        response = client.post("/api/tsf/tac/export", json={**payload, "format": fmt})
        assert response.status_code == 200, response.json
        if fmt == "excel":
            wb = load_workbook(io.BytesIO(response.data))
            assert "Missing evidence and limits" in wb.sheetnames
            assert all(cell.data_type != "f" for sheet in wb for row in sheet for cell in row)
            rendered = str(wb.sheetnames) + str([list(sheet.values) for sheet in wb])
            wb.close()
        elif fmt == "word":
            doc = Document(io.BytesIO(response.data))
            rendered = "\n".join(p.text for p in doc.paragraphs)
        elif fmt == "pdf":
            assert response.data.startswith(b"%PDF")
            rendered = pdf_streams(response.data).decode("latin-1")
        else:
            rendered = response.data.decode()
        for phrase in ("Incident description", "Incident timeline", "Selected evidence", "Missing evidence and limits",
                       "Synthetic incident", "connection timed out", "no route found", "show_log_system.txt"):
            assert phrase in rendered, (fmt, phrase)
        for secret in ("synthetic-password", "synthetic-key-content", "synthetic-pem-content",
                       "synthetic-token", "synthetic-xml-attribute-content", "client-forged-evidence", "1234567890"):
            assert secret not in rendered, (fmt, secret)
    assert client.post("/api/tsf/tac/export", json={**payload, "format": "invalid"}).status_code == 400
    assert client.post("/api/tsf/tac/export", json={**payload, "start": "2027-01-01T00:00"}).status_code == 400
    for ref in ({"file": "../outside", "line": 1}, {"file": "show_log_system.txt", "line": 0}):
        assert client.post("/api/tsf/tac/export", json={**payload, "evidence": [ref]}).status_code == 400
    partial = client.post("/api/tsf/tac/export", json={**payload, "format": "text",
        "evidence": [{"file": "show_log_system.txt", "line": 1, "end_line": 50}]})
    assert b"Partial evidence" in partial.data
    block = client.post("/api/tsf/tac/export", json={**payload, "format": "text",
        "evidence": [{"file": "show_log_system.txt", "line": 12}]})
    assert b"synthetic-xml-attribute-content" not in block.data
    assert client.delete(f"/api/tsf/session/{sid}").status_code == 200
    assert client.post("/api/tsf/tac/export", json=payload).status_code == 404
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("fmt", ["text", "excel", "word", "pdf"])
def test_empty_selection_reports_coverage(tmp_path, fmt):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path)})
    client = app.test_client()
    sid = upload(client, {"other.txt": b"synthetic\n"})
    response = client.post("/api/tsf/tac/export", json={"session_id": sid, "format": fmt, "evidence": []})
    assert response.status_code == 200 and response.data
    assert client.delete(f"/api/tsf/session/{sid}").status_code == 200
