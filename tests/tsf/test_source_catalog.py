from types import SimpleNamespace
import tracemalloc

from fwmigrate.application.tsf.overview import evaluate_tsf_overview
from fwmigrate.tsf.source_catalog import build_source_catalog
from fwmigrate.tsf.source_capture import inspect_captures


def test_catalog_uses_metadata_and_marks_missing_and_unsupported():
    entries = {
        "a/show_log_globalprotect.txt": SimpleNamespace(rel_path="a/show_log_globalprotect.txt", is_text=True),
        "b/authd.log": SimpleNamespace(rel_path="b/authd.log", is_text=False),
    }
    index = SimpleNamespace(file_index=entries)
    result = evaluate_tsf_overview(index)
    gp = result["catalog"][0]
    assert gp["total"] == 2
    assert [row["status"] for row in gp["files"]] == ["Unscanned", "Unsupported"]
    assert "gpsvc.log" in gp["missing"]
    inspected = build_source_catalog(index, [{"Source": "a/show_log_globalprotect.txt"}])
    assert inspected[0]["files"][0]["status"] == "Inspected"


def test_catalog_bounds_large_index_without_opening_logs():
    entries = {f"{i}/show_log_system.txt": SimpleNamespace(rel_path=f"{i}/show_log_system.txt", is_text=True)
               for i in range(5000)}
    tracemalloc.start()
    result = build_source_catalog(SimpleNamespace(file_index=entries))
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    group = next(item for item in result if item["category"] == "System Resources")
    assert group["total"] == 5000 and len(group["files"]) == 50 and group["omitted"] == 4950
    assert peak < 16 * 1024 * 1024


def test_embedded_commands_and_routing_shortcut_are_distinct(tmp_path):
    path = tmp_path / "techsupport.txt"
    path.write_text("> show routing route\nVIRTUAL ROUTER: blue\n"
                    "> show high-availability all\nInvalid syntax\n"
                    "> show vpn flow\n", encoding="utf-8")
    entries = {name: SimpleNamespace(name=name, rel_path=name, abs_path=tmp_path / name, is_text=True)
               for name in ("techsupport.txt", "routed.log")}
    index = SimpleNamespace(session_root=tmp_path, file_index=entries)
    captures = inspect_captures(index)
    assert [c["status"] for c in captures["captures"]] == ["CLI capture", "Unsupported format", "Partial"]
    catalog = {g["category"]: g for g in build_source_catalog(index, capture_info=captures)}
    routing = catalog["Network & Routing"]
    assert routing["shortcut"]["path"] == "routed.log"
    assert routing["embedded"][0]["command"] == "show routing route"
    assert "show_routing_route.txt" in routing["missing"]
    assert inspect_captures(index) is captures
