import json
import os
import subprocess
import sys
from io import BytesIO
from pathlib import Path
from types import ModuleType

import pytest
from openpyxl import load_workbook

from fwmigrate.native_runtime import load_extension, native_status


from fwmigrate.source_reporting import fast_xlsx
from fwmigrate.source_reporting.excel_lifecycle import new_report_workbook, report_workbook, save_report_workbook
from scripts.build.verify_native_runtime import verify_native_runtime


def test_required_loader_rejects_missing_extension(monkeypatch):
    monkeypatch.setattr("fwmigrate.native_runtime.importlib.import_module", lambda _: (_ for _ in ()).throw(ImportError()))
    with pytest.raises(ImportError, match="Required native extension"):
        load_extension("not_a_real_native_module")


def test_loader_does_not_hide_non_import_processing_errors(monkeypatch):
    monkeypatch.setattr("fwmigrate.native_runtime.importlib.import_module", lambda _: (_ for _ in ()).throw(RuntimeError("broken native call")))
    with pytest.raises(RuntimeError, match="broken native call"):
        load_extension("not_a_real_native_module")


def test_native_status_exposes_only_module_metadata(monkeypatch):
    module = ModuleType("fake_native")
    module.API_VERSION = 1
    monkeypatch.setattr("fwmigrate.native_runtime.importlib.import_module", lambda _: module)

    assert load_extension("fake_native") is module
    assert native_status()["fake_native"] == {
        "enabled": True,
        "available": True,
        "api_version": 1,
        "target": "native",
        "build_info": None,
    }


def test_runtime_verifier_fails_when_a_required_extension_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "fwmigrate.native_runtime.importlib.import_module",
        lambda _: (_ for _ in ()).throw(ImportError("missing")),
    )
    with pytest.raises(RuntimeError, match="Native runtime verification failed"):
        verify_native_runtime(tmp_path)


@pytest.mark.native
@pytest.mark.parity
def test_fast_worksheet_native_and_python_paths_write_equivalent_xlsx(monkeypatch):
    if os.environ.get("FWMIGRATE_NATIVE_MODE") == "off":
        pytest.skip("Native worksheet delegation is covered by the required-native job")
    native = pytest.importorskip("fwmigrate.source_reporting._fast_xlsx_native")
    original = native.serialize_rows_batch
    native_calls = []

    def delegated(*args):
        native_calls.append(len(args[0]))
        return original(*args)

    monkeypatch.setattr(native, "serialize_rows_batch", delegated)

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

    def read_rows(contents):
        workbook = load_workbook(BytesIO(contents), read_only=True, data_only=True)
        try:
            return list(workbook["Summary"].iter_rows(values_only=True))
        finally:
            workbook.close()

    assert read_rows(native_bytes) == [
        ("FortiGate", "wan1", 10),
        ("interface", None, True),
    ]

    monkeypatch.setattr(fast_xlsx, "_fast_xlsx_native", None)
    with pytest.raises(ImportError, match="_fast_xlsx_native"):
        export()


_REPO_ROOT = Path(__file__).resolve().parents[2]


def _run_native_probe(mode: str, *, block_native: bool) -> dict[str, object]:
    script = """
import importlib.abc
import json
import sys

BLOCK_NATIVE = __BLOCK_NATIVE__
BLOCKED = {
    "fwmigrate.sanitization._sanitize_native",
    "fwmigrate.analysis.objects._ip_native",
}

if BLOCK_NATIVE:
    class _BlockNativeFinder(importlib.abc.MetaPathFinder):
        def find_spec(self, fullname, path=None, target=None):
            if fullname in BLOCKED:
                raise ModuleNotFoundError(f"Blocked in isolated test: {fullname}", name=fullname)
            return None

    sys.meta_path.insert(0, _BlockNativeFinder())

from fwmigrate.native_runtime import native_status

required_errors = {}
modules = (
    ("anonymizer", "fwmigrate.sanitization.config_anonymizer", "_sanitize_native"),
    ("asa_fg", "fwmigrate.conversion.cisco_asa_to_fortigate.semantics.address_space", "_ip_native"),
    ("asa_pa", "fwmigrate.conversion.cisco_asa_to_palo_alto.semantics.address_space", "_ip_native"),
)
loaded_attrs = {}
imported = {}
for key, mod_name, attr_name in modules:
    try:
        mod = __import__(mod_name, fromlist=[attr_name])
    except ImportError as exc:
        required_errors[key] = f"{type(exc).__name__}: {exc}"
    else:
        imported[key] = mod
        loaded_attrs[key] = getattr(mod, attr_name) is not None

outputs = {}
if "anonymizer" in imported:
    opts = imported["anonymizer"].SanitizeOptions(mode="full_anonymize", shift_private_ips=True)
    res = imported["anonymizer"].sanitize_config(
        "config firewall address\\n edit Web\\n  set subnet 52.10.20.30 255.255.255.255\\n next\\nend\\n",
        options=opts,
        vendor="fortigate",
    )
    outputs["anonymizer_masked"] = "52.10.20.30" not in res.sanitized_text

for key in ("asa_fg", "asa_pa"):
    if key in imported:
        cls = imported[key].AddressSpace
        a = cls.from_cidr("10.0.0.0/24").union(cls.from_cidr("10.0.1.0/24"))
        outputs[key] = list(a.to_cidrs())

print(json.dumps({
    "loaded": loaded_attrs,
    "required_errors": required_errors,
    "status": native_status(),
    "outputs": outputs,
}))
""".replace("__BLOCK_NATIVE__", "True" if block_native else "False")
    env = dict(os.environ)
    env["FWMIGRATE_NATIVE_MODE"] = mode
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return json.loads(proc.stdout)


@pytest.mark.native
def test_isolated_process_loads_compiled_extensions():
    report = _run_native_probe("required", block_native=False)
    status = report["status"]
    assert report["required_errors"] == {}
    assert report["loaded"] == {"anonymizer": True, "asa_fg": True, "asa_pa": True}
    for mod_name in ("fwmigrate.sanitization._sanitize_native", "fwmigrate.analysis.objects._ip_native"):
        assert status[mod_name]["enabled"] is True
        assert status[mod_name]["available"] is True
    assert report["outputs"] == {
        "anonymizer_masked": True,
        "asa_fg": ["10.0.0.0/23"],
        "asa_pa": ["10.0.0.0/23"],
    }


def test_isolated_process_rejects_unavailable_extensions():
    report = _run_native_probe("required", block_native=True)
    status = report["status"]
    assert set(report["required_errors"]) == {"anonymizer", "asa_fg", "asa_pa"}
    assert "fwmigrate.sanitization._sanitize_native" in report["required_errors"]["anonymizer"]
    assert "fwmigrate.analysis.objects._ip_native" in report["required_errors"]["asa_fg"]
    assert "fwmigrate.analysis.objects._ip_native" in report["required_errors"]["asa_pa"]
    for mod_name in ("fwmigrate.sanitization._sanitize_native", "fwmigrate.analysis.objects._ip_native"):
        assert status[mod_name] == {
            "enabled": True,
            "available": False,
            "fallback_reason": "ModuleNotFoundError",
        }


@pytest.mark.fallback
def test_app_startup_defers_anonymizer_and_asa_address_space_imports():
    code = "\n".join((
        "import sys",
        "from fwmigrate.web import create_app",
        "create_app({'TESTING': True})",
        "for mod in (",
        "    'fwmigrate.sanitization.config_anonymizer',",
        "    'fwmigrate.sanitization._sanitize_native',",
        "    'fwmigrate.conversion.cisco_asa_to_fortigate.semantics.address_space',",
        "    'fwmigrate.conversion.cisco_asa_to_palo_alto.semantics.address_space',",
        "    'fwmigrate.analysis.objects._ip_native',",
        "):",
        "    assert mod not in sys.modules, f'Unexpected eager import: {mod}'",
    ))
    subprocess.run([sys.executable, "-c", code], cwd=_REPO_ROOT, check=True, timeout=60)


@pytest.mark.fallback
def test_deferred_browser_extension_resolves_after_package_install(monkeypatch):
    import fwmigrate.native_runtime as runtime

    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "auto")
    monkeypatch.setattr(runtime, "_PENDING", set())
    monkeypatch.setattr(runtime, "_FAILED", set())
    monkeypatch.setattr(runtime, "_STATUS", {})
    name = "synthetic.extension"
    module = ModuleType(name)
    module.API_VERSION = 1
    imports = []
    def load(target):
        imports.append(target)
        return module
    monkeypatch.setattr(runtime.importlib, "import_module", load)
    runtime.configure_wasm_extensions([name])
    reference = runtime.extension_reference(name)
    assert not reference
    assert getattr(reference, "API_VERSION", None) is None
    assert not imports
    runtime.complete_wasm_package([name], loaded=True)
    assert reference and reference.API_VERSION == 1
    assert imports == [name]
    missing = "synthetic.missing"
    runtime.configure_wasm_extensions([missing])
    missing_reference = runtime.extension_reference(missing)
    runtime.complete_wasm_package([missing], loaded=False)
    assert not missing_reference
    assert getattr(missing_reference, "API_VERSION", None) is None
    assert imports == [name]
