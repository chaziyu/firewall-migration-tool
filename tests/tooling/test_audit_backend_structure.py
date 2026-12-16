"""Synthetic fixtures for the backend structure audit."""

from scripts.audits.audit_backend_structure import audit


def test_structure_metrics_and_static_cycle(tmp_path):
    source = tmp_path / "src" / "fwmigrate"
    source.mkdir(parents=True)
    (source / "__init__.py").write_text("", encoding="utf-8")
    body = "\n".join(["    value = 1"] * 101 + ["    return value"])
    (source / "a.py").write_text("from . import b\n\ndef first():\n" + body + "\n", encoding="utf-8")
    (source / "b.py").write_text("from . import a\n\ndef second():\n" + body + "\n", encoding="utf-8")
    result = audit(tmp_path)
    assert result["python_files"] == 3
    assert result["package_markers"] == 1
    assert len(result["functions_over_100_loc"]) == 2
    assert len(result["exact_function_body_duplicates"]) == 1
    assert result["static_cycle_witnesses"] == [["fwmigrate.a", "fwmigrate.b", "fwmigrate.a"]]
    assert result["parse_errors"] == []


def test_parse_errors_are_reported(tmp_path):
    source = tmp_path / "src" / "fwmigrate"
    source.mkdir(parents=True)
    (source / "invalid.py").write_text("def broken(:\n", encoding="utf-8")
    assert audit(tmp_path)["parse_errors"][0]["path"] == "invalid.py"
