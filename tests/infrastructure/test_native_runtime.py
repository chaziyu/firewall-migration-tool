import os
from io import BytesIO
from types import ModuleType

import pytest
from openpyxl import load_workbook

from fwmigrate.native_runtime import feature_enabled, load_extension, native_status


def test_feature_enabled_uses_existing_native_feature_flag(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_NATIVE_EXCEL_BATCH", "0")
    assert feature_enabled("excel_batch") is False
    monkeypatch.setenv("FWMIGRATE_NATIVE_EXCEL_BATCH", "1")
    assert feature_enabled("excel_batch") is True


from fwmigrate.source_reporting import fast_xlsx
from fwmigrate.source_reporting.excel_lifecycle import new_report_workbook, report_workbook, save_report_workbook
from scripts.build.verify_native_runtime import verify_native_runtime


@pytest.mark.fallback
def test_native_mode_off_skips_extension_import(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "off")
    assert load_extension("not_a_real_native_module") is None
    assert native_status()["not_a_real_native_module"]["fallback_reason"] == "disabled"


@pytest.mark.fallback
def test_auto_falls_back_for_missing_extension(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "auto")
    monkeypatch.setattr("fwmigrate.native_runtime.importlib.import_module", lambda _: (_ for _ in ()).throw(ImportError()))
    assert load_extension("not_a_real_native_module") is None


@pytest.mark.fallback
def test_required_mode_rejects_missing_or_disabled_extension(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "required")
    monkeypatch.setattr("fwmigrate.native_runtime.importlib.import_module", lambda _: (_ for _ in ()).throw(ImportError()))
    with pytest.raises(ImportError, match="Required native extension"):
        load_extension("not_a_real_native_module")

    monkeypatch.setenv("FWMIGRATE_NATIVE_EXCEL_ROWS", "false")
    with pytest.raises(ImportError, match="disabled"):
        load_extension("not_a_real_native_module", feature="excel_rows")


@pytest.mark.fallback
def test_auto_does_not_hide_non_import_processing_errors(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "auto")
    monkeypatch.setattr("fwmigrate.native_runtime.importlib.import_module", lambda _: (_ for _ in ()).throw(RuntimeError("broken native call")))
    with pytest.raises(RuntimeError, match="broken native call"):
        load_extension("not_a_real_native_module")


@pytest.mark.fallback
def test_native_status_exposes_only_module_metadata(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "auto")
    module = ModuleType("fake_native")
    module.API_VERSION = 1
    monkeypatch.setattr("fwmigrate.native_runtime.importlib.import_module", lambda _: module)

    assert load_extension("fake_native") is module
    assert native_status()["fake_native"] == {
        "enabled": True,
        "available": True,
        "api_version": 1,
        "build_info": None,
    }


@pytest.mark.fallback
def test_runtime_verifier_fails_when_a_required_extension_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "fwmigrate.native_runtime.importlib.import_module",
        lambda _: (_ for _ in ()).throw(ImportError("missing")),
    )
    with pytest.raises(RuntimeError, match="Native runtime verification failed"):
        verify_native_runtime(tmp_path)


@pytest.mark.fallback
def test_required_loader_rejects_disabled_native_feature(monkeypatch):
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "required")
    monkeypatch.setenv("FWMIGRATE_NATIVE_EXCEL_ROWS", "false")
    with pytest.raises(ImportError, match="disabled"):
        load_extension("fwmigrate.source_reporting._fast_xlsx_native", feature="excel_rows")


@pytest.mark.native
@pytest.mark.parity
def test_fast_worksheet_native_and_python_paths_write_equivalent_xlsx(monkeypatch):
    if os.environ.get("FWMIGRATE_NATIVE_MODE") == "off":
        pytest.skip("Native worksheet delegation is covered by the required-native job")
    native = pytest.importorskip("fwmigrate.source_reporting._fast_xlsx_native")
    monkeypatch.setattr(fast_xlsx, "_excel_batch_enabled", False)
    original = native.serialize_row
    native_calls = []

    def delegated(*args):
        native_calls.append(args[0])
        return original(*args)

    monkeypatch.setattr(native, "serialize_row", delegated)

    def export():
        output = BytesIO()
        with report_workbook(new_report_workbook()) as workbook:
            sheet = workbook.create_sheet("Summary")
            sheet.append(["FortiGate", "wan1", 10])
            sheet.append(["interface", None, True])
            save_report_workbook(workbook, output)
        return output.getvalue()

    native_bytes = export()
    assert native_calls
    monkeypatch.setattr(fast_xlsx, "_fast_xlsx_native", None)
    fallback_bytes = export()

    def read_rows(contents):
        workbook = load_workbook(BytesIO(contents), read_only=True, data_only=True)
        try:
            return list(workbook["Summary"].iter_rows(values_only=True))
        finally:
            workbook.close()

    assert read_rows(native_bytes) == read_rows(fallback_bytes) == [
        ("FortiGate", "wan1", 10),
        ("interface", None, True),
    ]
