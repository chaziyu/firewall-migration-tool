"""Architecture boundary tests for source reporting and normalized web report contracts."""

from __future__ import annotations

import ast
from copy import deepcopy
import json
from pathlib import Path

import pytest

from fwmigrate.source_reporting import SourceReportRegistry
from fwmigrate.source_reporting.web_report import REPORT_SECTIONS, normalize_web_report
import fwmigrate.web_api.source as web_source
from tests.support.architecture import SRC_ROOT, TESTS_ROOT, iter_imported_modules, parse_python_ast, within_package


def test_source_reporting_does_not_import_web_cli_conversion_or_legacy_ir():
    forbidden = (
        "flask",
        "werkzeug",
        "click",
        "fwmigrate.conversion",
        "fwmigrate.web",
        "fwmigrate.web_api",
        "fwmigrate.web_support",
        "fwmigrate.main",
        "fwmigrate.ir",
    )
    violations: list[tuple[str, list[str]]] = []
    for path in sorted((SRC_ROOT / "source_reporting").rglob("*.py")):
        bad = sorted(mod for mod in iter_imported_modules(path) if any(within_package(mod, p) for p in forbidden))
        if bad:
            violations.append((str(path.relative_to(SRC_ROOT)), bad))
    assert not violations, violations

    for path in (SRC_ROOT / "source_reporting").glob("*.py"):
        tree = parse_python_ast(path)
        imports = [node for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))]
        assert all(
            all(name.name != "IRConfig" for name in getattr(node, "names", ()))
            for node in imports
        ), path


def test_pm_checklist_evaluation_is_decoupled_from_excel_generation():
    checklist_path = SRC_ROOT / "analysis" / "maintenance" / "checklist.py"
    pm_excel_path = SRC_ROOT / "source_reporting" / "pm_excel.py"
    assert checklist_path.is_file()
    assert pm_excel_path.is_file()
    checklist_imports = iter_imported_modules(checklist_path)
    assert not any(within_package(mod, "openpyxl") for mod in checklist_imports)
    assert not any(within_package(mod, "fwmigrate.source_reporting") for mod in checklist_imports)


class _Reporter:
    vendor_id = "Example"
    supported_extensions = (".CFG",)

    def analyze_source(self, source, **options):
        return {"source": source}

    def build_preview(self, analysis, **options):
        return analysis

    def export_excel(self, analysis, output, **options):
        output.write(analysis)


def test_source_report_registry_dispatches_and_keeps_vendor_results_opaque():
    registry = SourceReportRegistry()
    reporter = _Reporter()
    registry.register(reporter)

    assert registry.get(" example ") is reporter
    assert registry.for_extension("cfg") == (reporter,)
    assert reporter.build_preview(reporter.analyze_source("vendor data")) == {"source": "vendor data"}
    assert registry.get("example").build_preview(reporter.analyze_source("opaque")) == {"source": "opaque"}

    with pytest.raises(ValueError):
        registry.register(_Reporter())


def test_source_excel_endpoint_does_not_use_legacy_ir_exporter():
    tree = parse_python_ast(Path(web_source.__file__))
    endpoint = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "extract_excel"
    )
    assert not any(
        isinstance(node, ast.Name) and node.id == "IRExcelExporter"
        for node in ast.walk(endpoint)
    )
    assert any(
        isinstance(node, ast.Attribute) and node.attr == "export_excel"
        for node in ast.walk(endpoint)
    )


def test_normalize_web_report_adds_empty_sections_without_mutating_input():
    report = {"vendor": "example", "summary": {"interfaces": 1}, "interface_topology": [{"name": "wan"}]}
    normalized = normalize_web_report(report, "example")

    assert report == {"vendor": "example", "summary": {"interfaces": 1}, "interface_topology": [{"name": "wan"}]}
    assert normalized["sections"]["interfaces"] == [{"name": "wan"}]
    assert isinstance(normalized["summary"], dict)
    assert isinstance(normalized["sections"], dict)
    assert normalized["schema_version"] == 2
    assert normalized["vendor"] == "example"
    assert all(name in normalized["sections"] for name in REPORT_SECTIONS)
    json.dumps(normalized)


def test_normalize_empty_report_adds_required_sections():
    report = normalize_web_report({"summary": {}}, "example")
    assert isinstance(report["summary"], dict)
    assert isinstance(report["sections"], dict)
    assert all(name in report["sections"] for name in REPORT_SECTIONS)
    assert all(report["sections"][name] == [] for name in REPORT_SECTIONS)


def test_default_copy_isolates_nested_rows_and_preserves_report_fields():
    report = {"summary": {}, "source": {"addresses": [{"name": "a", "members": [], "unknown": None, "enabled": False}]}}
    before = deepcopy(report)
    normalized = normalize_web_report(report, "example")
    normalized["sections"]["addresses"][0]["members"].append("changed")
    assert report == before


def test_owned_report_matches_copy_and_detaches_all_modified_maps():
    shared = {
        "summary": {"objects": {}, "validation": {"severity_counts": {}}},
        "sections": {"validation": [{"severity": "WARNING"}], "addresses": [{"members": []}]},
        "source": {"unknown": None, "empty": [], "enabled": False},
    }
    before = deepcopy(shared)
    expected = normalize_web_report(shared, "example")
    owned = dict(shared)
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(
            "fwmigrate.source_reporting.web_report.deepcopy",
            lambda _: pytest.fail("owned reports must not deepcopy rows"),
        )
        assert normalize_web_report(owned, "example", copy=False) is owned
    assert owned == expected
    assert shared == before
    assert owned["sections"]["addresses"][0] is shared["sections"]["addresses"][0]
    assert isinstance(owned["summary"], dict)
    assert isinstance(owned["sections"], dict)
    assert all(name in owned["sections"] for name in REPORT_SECTIONS)


def test_web_report_v2_preserves_source_digest():
    normalized = normalize_web_report({"summary": {}, "source_digest": "a" * 64}, "example")
    assert normalized["schema_version"] == 2
    assert normalized["source_digest"] == "a" * 64


def test_lifecycle_data_is_owned_by_analysis_and_reporting_does_not_reexport_evaluation():
    assert not (SRC_ROOT / "source_reporting" / "lifecycle_data").exists()
    canonical_dir = SRC_ROOT / "analysis" / "maintenance" / "lifecycle_data"
    assert canonical_dir.is_dir()
    assert {path.name for path in canonical_dir.glob("*.json")} == {
        "cisco_asa_lifecycle.json",
        "fortigate_lifecycle.json",
        "fortios_supported_models.json",
        "paloalto_lifecycle.json",
    }

    retired_eval_symbols = {
        "clear_lifecycle_cache",
        "derive_fortigate_model_from_serial",
        "evaluate_cisco_asa_lifecycle",
        "evaluate_fortigate_lifecycle",
        "evaluate_paloalto_lifecycle",
        "is_live_cache_warm",
        "is_pa_live_cache_warm",
        "normalize_fortigate_model",
    }
    reporting_lifecycle = SRC_ROOT / "source_reporting" / "lifecycle.py"
    reporting_tree = parse_python_ast(reporting_lifecycle)
    imported_names = {
        alias.name
        for node in ast.walk(reporting_tree)
        if isinstance(node, ast.ImportFrom) and node.module == "fwmigrate.analysis.maintenance.lifecycle"
        for alias in node.names
    }
    assert not (imported_names & retired_eval_symbols), imported_names & retired_eval_symbols

    violations: list[str] = []
    for root_dir, base_pkg in ((SRC_ROOT, "fwmigrate"), (TESTS_ROOT, "tests")):
        for path in sorted(root_dir.rglob("*.py")):
            mods = iter_imported_modules(path, root=root_dir, base_package=base_pkg, include_aliases=True)
            for sym in retired_eval_symbols:
                if f"fwmigrate.source_reporting.lifecycle.{sym}" in mods:
                    violations.append(f"{path.relative_to(root_dir.parent)}:{sym}")
    assert not violations, violations
