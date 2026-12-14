"""Architecture boundary tests for vendor pipelines and source model invariants."""

from __future__ import annotations

import ast

from fwmigrate.extraction.models import ExtractionStatus
from tests.support.architecture import SRC_ROOT, parse_python_ast


def test_fortigate_pipeline_has_no_noop_extraction_config_layer():
    fortigate = SRC_ROOT / "vendors" / "fortigate"
    assert not (fortigate / "config.py").exists()

    extractor = parse_python_ast(fortigate / "extraction" / "extractor.py")
    export = parse_python_ast(fortigate / "export" / "excel.py")

    extract_function = next(
        node for node in extractor.body
        if isinstance(node, ast.FunctionDef) and node.name == "extract_fortigate_config"
    )
    export_function = next(
        node for node in export.body
        if isinstance(node, ast.FunctionDef) and node.name == "export_excel"
    )

    assert "config" not in {argument.arg for argument in (*extract_function.args.args, *extract_function.args.kwonlyargs)}
    assert "config" not in {argument.arg for argument in (*export_function.args.args, *export_function.args.kwonlyargs)}


def test_palo_source_model_relationships_and_extraction_boundaries():
    vendor = SRC_ROOT / "vendors" / "palo_alto"

    def relative_import_froms(path):
        tree = parse_python_ast(path)
        return [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]

    assert not any(".export" in item or ".web_report" in item for item in relative_import_froms(vendor / "source_model.py"))
    ref_files = sorted((vendor / "relationships" / "references").glob("*.py"))
    assert ref_files
    for ref_file in ref_files:
        assert not any(".export" in item or ".web_report" in item for item in relative_import_froms(ref_file))

    assert not any(".export" in item for item in relative_import_froms(vendor / "extraction" / "extractor.py"))


def test_source_models_do_not_reintroduce_migration_fields():
    forbidden = {"migration_status", "migration_impact"}
    found = []
    for path in SRC_ROOT.rglob("*.py"):
        tree = parse_python_ast(path)
        for class_node in (node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)):
            for node in class_node.body:
                target = node.target if isinstance(node, ast.AnnAssign) else None
                if target is None and isinstance(node, ast.Assign) and len(node.targets) == 1:
                    target = node.targets[0]
                if isinstance(target, ast.Name) and target.id in forbidden:
                    found.append(f"{path}:{target.id}")

    assert not found, "Forbidden source-model fields: " + ", ".join(found)


def test_shared_extraction_status_has_no_migration_enum_members():
    assert not {"NORMALIZED", "PARTIALLY_NORMALIZED"} & ExtractionStatus.__members__.keys()
