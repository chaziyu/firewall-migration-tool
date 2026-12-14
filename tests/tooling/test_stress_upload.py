"""Tests for scripts/browser/stress_upload.py file resolution and scheduling."""

from __future__ import annotations

import importlib.util
import random
from pathlib import Path

import pytest

_SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "browser" / "stress_upload.py"


def _load_stress_upload():
    spec = importlib.util.spec_from_file_location("stress_upload", _SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_parse_extensions_normalizes_and_deduplicates():
    mod = _load_stress_upload()
    assert mod._parse_extensions(None) == mod.DEFAULT_CONFIG_EXTENSIONS
    assert mod._parse_extensions("   ") == mod.DEFAULT_CONFIG_EXTENSIONS
    assert mod._parse_extensions("conf, .CFG , xml, .conf") == (".conf", ".cfg", ".xml")
    with pytest.raises(SystemExit):
        mod._parse_extensions(" , ")


def test_resolve_config_files_single_file_and_missing(tmp_path):
    mod = _load_stress_upload()
    single = tmp_path / "fw1.conf"
    single.write_text("config system global\nend\n", encoding="utf-8")

    assert mod._resolve_config_files(single) == [single]

    with pytest.raises(SystemExit):
        mod._resolve_config_files(tmp_path / "missing.conf")


def test_resolve_config_files_folder_filters_and_recursion(tmp_path):
    mod = _load_stress_upload()
    b_cfg = tmp_path / "b.cfg"
    a_conf = tmp_path / "a.conf"
    c_xml = tmp_path / "c.XML"
    ignored = tmp_path / "notes.txt"
    nested_dir = tmp_path / "nested"
    nested_dir.mkdir()
    nested_conf = nested_dir / "d.conf"

    for p in (b_cfg, a_conf, c_xml, ignored, nested_conf):
        p.write_text("placeholder", encoding="utf-8")

    assert mod._resolve_config_files(tmp_path, recursive=False) == [a_conf, b_cfg, c_xml]
    assert mod._resolve_config_files(tmp_path, recursive=True) == [
        a_conf,
        b_cfg,
        c_xml,
        nested_conf,
    ]
    assert mod._resolve_config_files(tmp_path, extensions=(".txt",)) == [ignored]

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(SystemExit):
        mod._resolve_config_files(empty_dir)


def test_build_run_schedule_round_robin_and_shuffle(tmp_path):
    mod = _load_stress_upload()
    files = [tmp_path / f"fw{i}.conf" for i in range(1, 4)]

    round_robin = mod._build_run_schedule(files, runs=7, shuffle=False)
    assert round_robin == [
        files[0],
        files[1],
        files[2],
        files[0],
        files[1],
        files[2],
        files[0],
    ]

    shuffled = mod._build_run_schedule(files, runs=15, shuffle=True, rng=random.Random(42))
    assert len(shuffled) == 15
    assert set(shuffled) == set(files)
    assert all(prev != curr for prev, curr in zip(shuffled, shuffled[1:]))


def test_format_error_summary_collapses_and_truncates():
    mod = _load_stress_upload()
    assert mod._format_error_summary("  line1\n  line2\tline3  ") == "line1 line2 line3"
    assert mod._format_error_summary("short error", max_len=20) == "short error"
    truncated = mod._format_error_summary("a" * 30, max_len=10)
    assert truncated == "aaaaaaa..."
    assert len(truncated) == 10
