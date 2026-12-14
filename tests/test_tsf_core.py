import io
import stat
import time
import zipfile
from pathlib import Path

import pytest

pytestmark = pytest.mark.fallback

from fwmigrate.tsf.extractor import (
    cleanup_old_sessions,
    cleanup_session,
    get_session_path,
    is_valid_session_id,
    validate_and_extract,
)
from fwmigrate.tsf.file_preview import (
    MAX_READ_BYTES,
    page_containing_line,
    preview_file,
    read_page,
    search_in_file,
)
from fwmigrate.tsf.indexer import (
    build_file_index,
    drop_index,
    get_index,
    list_dir,
    start_content_indexing,
)
from fwmigrate.tsf.search import content_index_status, search_by_content, search_by_filename


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_validate_and_extract_security_screening_and_cleanup(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("opt/pancfg/mgmt/saved-configs/running-config.xml", b"<config><devices/></config>")
        zf.writestr("var/log/pan/mp-log.log", b"2026-01-01 INFO failover ready\nline2\n")
        zf.writestr("../escape.txt", b"should not escape")
        zf.writestr("bin/payload.exe", b"not actually exe but blocked ext")
        zf.writestr("scripts/run.txt", b"#!/bin/sh\necho hi\n")
        zf.writestr("deep/" + "/".join(["d"] * 22) + "/file.txt", b"too deep")

        sym = zipfile.ZipInfo("var/log/sym.txt")
        sym.create_system = 3
        sym.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(sym, b"/etc/passwd")

    res = validate_and_extract(buf.getvalue(), sessions_root=tmp_path)
    assert res.success is True
    assert is_valid_session_id(res.session_id)
    assert res.total_files == 2
    assert res.session_path is not None
    assert (res.session_path / "var/log/pan/mp-log.log").is_file()
    assert not (tmp_path / "escape.txt").exists()
    assert any(item.startswith("[traversal]") for item in res.skipped)
    assert any(item.startswith("[blocked-ext]") for item in res.skipped)
    assert any(item.startswith("[exec-sig]") for item in res.skipped)
    assert any(item.startswith("[depth-exceeded]") for item in res.skipped)
    assert any(item.startswith("[symlink]") for item in res.skipped)

    assert get_session_path(res.session_id, sessions_root=tmp_path) == res.session_path
    cleanup_session(res.session_id, sessions_root=tmp_path)
    assert get_session_path(res.session_id, sessions_root=tmp_path) is None


def test_validate_and_extract_rejects_bad_archives_and_invalid_ids(tmp_path: Path):
    assert not is_valid_session_id("../etc")
    assert not is_valid_session_id("not-a-uuid")
    assert get_session_path("../etc", sessions_root=tmp_path) is None
    cleanup_session("../etc", sessions_root=tmp_path)

    bad = validate_and_extract(b"not a zip", sessions_root=tmp_path)
    assert bad.success is False
    assert "not a valid ZIP" in bad.error

    empty = validate_and_extract(_make_zip_bytes({}), sessions_root=tmp_path)
    assert empty.success is False
    assert "empty" in empty.error.lower()

    oversized = validate_and_extract(
        _make_zip_bytes({"a.txt": b"x" * 2048}),
        max_zip_mb=0,
        sessions_root=tmp_path,
    )
    assert oversized.success is False
    assert "exceeds" in oversized.error.lower()


def test_cleanup_old_sessions_removes_expired_dirs(tmp_path: Path):
    old_dir = tmp_path / ("a" * 32)
    fresh_dir = tmp_path / ("b" * 32)
    old_dir.mkdir()
    fresh_dir.mkdir()
    old_time = time.time() - 10 * 3600
    import os
    os.utime(old_dir, (old_time, old_time))

    removed = cleanup_old_sessions(max_age_hours=6, sessions_root=tmp_path)
    assert removed == 1
    assert not old_dir.exists()
    assert fresh_dir.exists()


def test_indexer_search_and_preview_pagination(tmp_path: Path):
    lines = "\n".join(f"log-entry-{i} 10.20.30.40" if i == 505 else f"log-entry-{i}" for i in range(1, 520))
    zip_bytes = _make_zip_bytes({
        "var/log/mp-log.log": lines.encode("utf-8"),
        "var/log/other-mp-log.txt": b"secondary match\n",
        "opt/running-config.xml": b"<config>10.20.30.40</config>\n",
        "bin/blob.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    })
    res = validate_and_extract(zip_bytes, sessions_root=tmp_path)
    assert res.success and res.session_path is not None

    state = build_file_index(res.session_id, res.session_path)
    assert get_index(res.session_id) is state

    root_dirs, root_files = list_dir(state, "")
    assert root_dirs == ["bin", "opt", "var"]
    assert root_files == []

    fn_hits = search_by_filename(state, "mp-log.log")
    assert [h.name for h in fn_hits] == ["mp-log.log"]

    fn_prefix = search_by_filename(state, "mp-log")
    assert [h.name for h in fn_prefix] == ["mp-log.log", "other-mp-log.txt"]

    start_content_indexing(res.session_id)
    deadline = time.time() + 5.0
    while not state.content_ready and time.time() < deadline:
        time.sleep(0.02)
    assert state.content_ready is True
    ready, pct, msg = content_index_status(state)
    assert ready is True and pct == 1.0 and "3 searchable files" in msg

    groups = search_by_content(state, "10.20.30.40")
    assert len(groups) == 2

    preview = preview_file(res.session_path / "var/log/mp-log.log", lines_per_page=500)
    assert preview.success is True
    assert preview.total_pages == 2
    assert page_containing_line(preview, 505) == 1
    assert any(ln == 505 for ln, _ in read_page(preview, 1))
    assert search_in_file(preview, "10.20.30.40") == [(505, "log-entry-505 10.20.30.40")]

    bin_preview = preview_file(res.session_path / "bin/blob.png")
    assert bin_preview.success is False
    assert bin_preview.is_binary is True

    drop_index(res.session_id)
    assert get_index(res.session_id) is None
    cleanup_session(res.session_id, sessions_root=tmp_path)


def test_preview_file_lazily_pages_large_files_without_truncation(tmp_path: Path):
    big = tmp_path / "huge.log"
    big.write_bytes(b"a\n" * ((MAX_READ_BYTES // 2) + 500))
    preview = preview_file(big)
    assert preview.success is True
    assert preview.truncated is False
    assert preview.total_lines == (MAX_READ_BYTES // 2) + 500
    assert read_page(preview, 0)[0] == (1, "a")


def test_validate_and_extract_enforces_streaming_size_cap(tmp_path: Path, monkeypatch):
    import fwmigrate.tsf.extractor as extractor_mod

    monkeypatch.setattr(extractor_mod, "MAX_SINGLE_FILE_MB", 0)
    zip_bytes = _make_zip_bytes({
        "opt/running-config.xml": b"<config/>",
        "var/log/small.log": b"ok\n",
    })
    # Force info.file_size to 0 in zip central directory? Even without spoofing, 0 MB cap checks actual stream bytes.
    res = validate_and_extract(zip_bytes, sessions_root=tmp_path)
    assert res.success is False
    assert any(item.startswith("[file-too-large]") for item in res.skipped)


def _make_tgz_bytes(entries: list[tuple[str, bytes, int | None]]) -> bytes:
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data, sym_target_flag in entries:
            info = tarfile.TarInfo(name=name)
            if sym_target_flag is not None:
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                info.size = 0
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_validate_and_extract_tgz_security_screening_and_cleanup(tmp_path: Path):
    tgz_bytes = _make_tgz_bytes([
        ("./opt/pancfg/mgmt/saved-configs/running-config.xml", b"<config><devices/></config>", None),
        ("./var/log/pan/mp-log.log", b"2026-01-01 INFO failover ready\nline2\n", None),
        ("../escape.txt", b"should not escape", None),
        ("/abs/escape.txt", b"absolute path", None),
        ("bin/payload.exe", b"blocked ext", None),
        ("scripts/run.txt", b"#!/bin/sh\necho hi\n", None),
        ("deep/" + "/".join(["d"] * 22) + "/file.txt", b"too deep", None),
        ("var/log/sym.txt", b"", 1),
    ])
    tgz_path = tmp_path / "techsupport.tgz"
    tgz_path.write_bytes(tgz_bytes)

    res = validate_and_extract(tgz_path, sessions_root=tmp_path)
    assert res.success is True
    assert is_valid_session_id(res.session_id)
    assert res.total_files == 2
    assert res.session_path is not None
    assert (res.session_path / "opt/pancfg/mgmt/saved-configs/running-config.xml").is_file()
    assert (res.session_path / "var/log/pan/mp-log.log").is_file()
    assert not (tmp_path / "escape.txt").exists()
    assert any(item.startswith("[traversal]") for item in res.skipped)
    assert any(item.startswith("[blocked-ext]") for item in res.skipped)
    assert any(item.startswith("[exec-sig]") for item in res.skipped)
    assert any(item.startswith("[depth-exceeded]") for item in res.skipped)
    assert any(item.startswith("[symlink]") for item in res.skipped)
    cleanup_session(res.session_id, sessions_root=tmp_path)

    empty_tgz = _make_tgz_bytes([])
    empty_res = validate_and_extract(empty_tgz, sessions_root=tmp_path)
    assert empty_res.success is False
    assert "empty" in empty_res.error.lower()

    corrupt_path = tmp_path / "broken.tgz"
    corrupt_path.write_bytes(b"\x1f\x8bnot-a-valid-gzip")
    corrupt_res = validate_and_extract(corrupt_path, sessions_root=tmp_path)
    assert corrupt_res.success is False
    assert "not a valid TAR/TGZ" in corrupt_res.error


def test_preview_and_index_allow_rcs_and_rotated_text_while_blocking_binary(tmp_path: Path):
    zip_bytes = _make_zip_bytes({
        "opt/pancfg/mgmt/audit/cfg-audit.xml,v": b"head 1.2;\n1.2\nlog @commit@\n",
        "var/log/pan/mp-log.log.1": b"2026-01-01 rotated log entry\n",
        "bin/blob.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        "bin/payload.custombin": b"abc\x00\x01\x02def",
    })
    res = validate_and_extract(zip_bytes, sessions_root=tmp_path)
    assert res.success and res.session_path is not None

    rcs_preview = preview_file(res.session_path / "opt/pancfg/mgmt/audit/cfg-audit.xml,v")
    assert rcs_preview.success is True
    assert read_page(rcs_preview, 0)[0] == (1, "head 1.2;")

    rotated_preview = preview_file(res.session_path / "var/log/pan/mp-log.log.1")
    assert rotated_preview.success is True
    assert read_page(rotated_preview, 0)[0] == (1, "2026-01-01 rotated log entry")

    png_preview = preview_file(res.session_path / "bin/blob.png")
    assert png_preview.success is False
    assert png_preview.is_binary is True

    nul_preview = preview_file(res.session_path / "bin/payload.custombin")
    assert nul_preview.success is False
    assert nul_preview.is_binary is True

    state = build_file_index(res.session_id, res.session_path)
    assert state.file_index["opt/pancfg/mgmt/audit/cfg-audit.xml,v"].is_text is True
    assert state.file_index["var/log/pan/mp-log.log.1"].is_text is True
    assert state.file_index["bin/blob.png"].is_text is False

    drop_index(res.session_id)
    cleanup_session(res.session_id, sessions_root=tmp_path)
