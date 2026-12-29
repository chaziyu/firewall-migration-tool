import io
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from openpyxl import load_workbook
import pytest
from werkzeug.test import Client

from fwmigrate.web import create_app
from scripts.desktop_runtime.file_store import _DesktopOpenFileStore
from scripts.desktop_runtime.middleware import _LazyFlaskWSGI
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
    return wait_session(client, response)


def wait_session(client, response, **options):
    assert response.status_code == 202, response.json
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        progress = client.get(f"/api/tsf/progress/{response.json['job_id']}", **options).json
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


@pytest.mark.parametrize("suffix", [".zip", ".tgz", ".tar.gz"])
def test_desktop_direct_tsf_comparison(tmp_path, suffix, monkeypatch):
    root = tmp_path / "sessions"
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(root)})
    ready = threading.Event()
    ready.set()
    store = _DesktopOpenFileStore()
    middleware = _LazyFlaskWSGI(tmp_path, ready, {"app": app}, open_file_store=store,
                                desktop_token="test", require_desktop_token=True)
    client = Client(middleware)
    base = "http://127.0.0.1:5000"
    options = {"base_url": base, "environ_overrides": {"REMOTE_ADDR": "127.0.0.1"}}
    auth = {"X-Desktop-Token": "test"}
    native = {**auth, "X-Desktop-Native-Token": "test"}
    renderer = {**options, "headers": {**auth, "Origin": base}}
    register = "/_desktop_open/register-tsf"
    endpoint = "/api/tsf/open-local"
    a = tmp_path / "primary.ZIP"
    a.write_bytes(make_zip_bytes({"running-config.xml": running(), "unused.log": b"untouched"}))
    b = tmp_path / ("comparison" + suffix)
    data = running("192.0.2.2")
    if suffix == ".zip":
        b.write_bytes(make_zip_bytes({"running-config.xml": data, "unused.log": b"untouched"}))
    else:
        with tarfile.open(b, "w:gz") as tar:
            member = tarfile.TarInfo("running-config.xml")
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    originals = [a.read_bytes(), b.read_bytes()]
    assert client.post(register, json={"path": str(a)}, headers=auth, **options).status_code == 403
    assert client.post(register, json={"path": str(a)}, headers={**native, "Origin": base}, **options).status_code == 403
    assert app.test_client().post(endpoint, json={"path": str(a)}).status_code == 403
    assert client.post(endpoint, json={"path": str(a)}, **renderer).status_code == 400
    wrong = store.register_local(a)
    assert client.post(endpoint, json={"file_token": wrong}, **renderer).status_code == 400
    assert store.consume_local(wrong)
    changed = store.register_local(a, purpose="tsf")
    a.write_bytes(b"changed")
    assert client.post(endpoint, json={"file_token": changed}, **renderer).status_code == 400
    a.write_bytes(originals[0])

    # A successful job must never open a staged archive, even transiently.
    opened = []
    original_open = type(root).open

    def observe_open(path, *args, **kwargs):
        if path.name.startswith("_upload_"):
            opened.append(path.name)
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(type(root), "open", observe_open)
    sessions = []
    for path in (a, b):
        token = client.post(register, json={"path": str(path)}, headers=native, **options).json["token"]
        assert store.consume_local(token) is None
        payload = {"file_token": token}
        assert client.post(endpoint, json=payload, headers=auth, **options).status_code == 403
        response = client.post(endpoint, json=payload, **renderer)
        assert response.json["filename"] == path.name
        sessions.append(wait_session(client, response, **renderer))
        folder = root / sessions[-1]
        if path.suffix.lower() == ".zip":
            assert not list(folder.iterdir())
        else:
            assert (folder / "running-config.xml").read_bytes() == data
        assert client.post(endpoint, json=payload, **renderer).status_code == 400
    assert not opened
    compare = {"session_id": sessions[0], "comparison_session_id": sessions[1],
               "path": "running-config.xml", "comparison_path": "running-config.xml"}
    result = client.post("/api/tsf/configuration/compare", json=compare, **renderer)
    assert result.status_code == 200, result.json
    assert result.json["result"]["summary"]["modified"] >= 1
    for sid in sessions:
        assert (root / sid / "running-config.xml").exists()
        assert not (root / sid / "unused.log").exists()
    assert Client(middleware).post("/api/tsf/configuration/compare", json=compare, **renderer).status_code == 403
    for sid in sessions:
        assert client.delete(f"/api/tsf/session/{sid}", **renderer).status_code == 200
    assert not list(root.iterdir())
    assert [a.read_bytes(), b.read_bytes()] == originals


def test_desktop_tsf_thread_start_failure_preserves_archive(tmp_path, monkeypatch):
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(tmp_path / "sessions")})
    store = _DesktopOpenFileStore()
    path = tmp_path / "support.zip"
    original = make_zip_bytes({"running-config.xml": running()})
    path.write_bytes(original)
    client = app.test_client()

    def start():
        return client.post("/api/tsf/open-local", json={"file_token": store.register_local(path, purpose="tsf")},
                           environ_overrides={"fwmigrate.authenticated_desktop": True,
                                              "fwmigrate.consume_tsf_file": lambda t: store.consume_local(t, purpose="tsf")})

    def fail_start(_thread):
        raise RuntimeError("worker unavailable")

    with monkeypatch.context() as patch:
        patch.setitem(app.config, "TSF_MAX_ZIP_MB", 1)
        path.write_bytes(b"x" * (1024 * 1024 + 1))
        assert start().status_code == 413
        path.write_bytes(original)
        patch.setattr(threading.Thread, "start", fail_start)
        assert start().status_code == 500
    sid = wait_session(client, start())
    assert client.delete(f"/api/tsf/session/{sid}").status_code == 200
    assert path.read_bytes() == original


def test_desktop_zip_materializes_only_requested_members_and_checks_identity(tmp_path):
    root = tmp_path / "sessions"
    app = create_app({"TESTING": True, "WEB_MODE": "local", "TSF_SESSIONS_DIR": str(root)})
    client = app.test_client()
    store = _DesktopOpenFileStore()
    path = tmp_path / "support.zip"
    content = b"synthetic alert" + bytes([10])
    path.write_bytes(make_zip_bytes({"logs/first.log": content, "logs/second.log": b"later",
                                     "unused.dat": b"untouched", "../unsafe.txt": b"excluded",
                                     "disguised.txt": b"MZblocked"}))
    response = client.post("/api/tsf/open-local", json={"file_token": store.register_local(path, purpose="tsf")},
                           environ_overrides={"fwmigrate.authenticated_desktop": True,
                                              "fwmigrate.consume_tsf_file": lambda t: store.consume_local(t, purpose="tsf")})
    sid = wait_session(client, response)
    folder = root / sid
    storage = app.extensions["tsf_session_manager"].require_index(sid).storage

    def get(endpoint, **params):
        return client.get("/api/tsf/" + endpoint, query_string={"session_id": sid, **params})

    try:
        assert set(get("files").json["files"]) == {"logs/first.log", "logs/second.log", "unused.dat"}
        assert get("tree", path="logs").status_code == 200
        assert get("search", mode="filename", q="first").json["results"]
        assert not list(folder.iterdir())
        first = "logs/first.log"
        with storage.reading(), ThreadPoolExecutor(max_workers=4) as pool:
            assert all(value == content for value in pool.map(lambda _: storage.materialize(first).read_bytes(), range(8)))
            assert storage.cached_bytes == len(content)
            storage.trim(0)
            assert (folder / first).exists()
        storage.trim(0)
        assert not (folder / first).exists()
        assert get("file", path=first).json["lines"] == [[1, "synthetic alert"]]
        assert not (folder / "logs/second.log").exists()
        with get("download", path=first) as download:
            assert download.data == content
        assert get("search", mode="content", q="later").json["results"][0]["rel_path"] == "logs/second.log"
        assert not (folder / "unused.dat").exists()
        with path.open("ab") as stream:
            stream.write(b"changed")
        assert get("file", path=first).status_code == 400
        assert get("tree").status_code == 400
    finally:
        assert client.delete(f"/api/tsf/session/{sid}").status_code == 200
    assert storage.closed and not folder.exists()
    path.rename(tmp_path / "released.zip")
