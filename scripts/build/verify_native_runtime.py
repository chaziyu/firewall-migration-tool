"""Verify the complete native runtime in a fresh Python process."""

from __future__ import annotations

import argparse
import importlib
import importlib.machinery
import json
import os
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from scripts.build.build_native_exts import native_extension_modules


_REQUIRED_CALLABLES = {
    "fwmigrate.collection.checkpoint._checkpoint_native": ("copy_text", "fwset_tokens", "scan_fields", "compact_copy_rows", "scan_rule_lines"),
    "fwmigrate.tsf._tsf_native": (
        "search_files",
        "is_binary",
        "index_preview_offsets",
        "search_single_file",
    ),
    "fwmigrate.source_reporting._fast_xlsx_native": ("serialize_row", "serialize_rows_batch", "serialize_readable_row"),
    "fwmigrate.analysis.objects._ip_native": (
        "parse_ipv4_range",
        "merge_intervals_u64",
        "intersect_intervals_u64",
        "difference_intervals_u64",
        "intervals_overlap_u64",
        "partition_intervals_u64",
        "build_ip_index",
        "query_ip",
        "query_range",
        "query_subnet",
        "batch_match",
        "ip_index_memory_usage_bytes",
    ),
    "fwmigrate.analysis.objects._reference_graph_native": (
        "build_graph",
        "get_references",
        "get_reverse_references",
        "get_dependencies",
        "detect_cycles",
        "memory_usage_bytes",
    ),
    "fwmigrate.sanitization._sanitize_native": (
        "is_sensitive_key",
        "sanitize_xml_secret_text",
        "sanitize_raw_text",
        "scan_ipv4_tokens",
        "scan_email_tokens",
        "scan_fqdn_tokens",
    ),
    "fwmigrate.vendors.fortigate._fortigate_native": (
        "parse_fortigate_config",
        "parse_fortigate_compact",
        "compact_get_top_info",
        "compact_get_config_info",
        "compact_get_edit_info",
        "compact_get_commands",
        "compact_memory_usage_bytes",
        "compact_release",
        "evaluate_commands",
    ),
    "fwmigrate.vendors.juniper_srx._juniper_native": (
        "tokenize_display_set",
        "build_command_store",
        "query_prefix",
        "get_commands_batch",
        "store_memory_usage_bytes",
    ),
}
_FEATURES = {
    "fwmigrate.collection.checkpoint._checkpoint_native": "checkpoint_backup",
    "fwmigrate.source_reporting._fast_xlsx_native": "excel_rows",
    "fwmigrate.analysis.objects._reference_graph_native": "reference_graph",
    "fwmigrate.vendors.fortigate._fortigate_native": "fortigate_extraction",
}


def _validate_module(module: ModuleType, module_name: str, install_root: Path) -> dict[str, object]:
    origin = Path(module.__file__).resolve() if getattr(module, "__file__", None) else None
    if origin is None or not any(str(origin).endswith(suffix) for suffix in importlib.machinery.EXTENSION_SUFFIXES):
        raise ImportError(f"{module_name} did not load from a binary extension")

    parts = module_name.split(".")
    package_dir = (install_root / Path(*parts[:-1])).resolve()
    if origin.parent != package_dir or not origin.is_relative_to(install_root.resolve()):
        raise ImportError(f"{module_name} loaded outside its expected installation package")

    missing = [name for name in _REQUIRED_CALLABLES[module_name] if not callable(getattr(module, name, None))]
    if missing:
        raise ImportError(f"{module_name} is missing required callable exports")
    return {
        "module": module_name,
        "origin": str(origin),
        "loader": type(module.__spec__.loader).__name__ if module.__spec__ else None,
        "api_version": getattr(module, "API_VERSION", None),
        "build_info": getattr(module, "BUILD_INFO", None),
        "callables": list(_REQUIRED_CALLABLES[module_name]),
    }


def verify_native_runtime(install_root: Path) -> list[dict[str, object]]:
    install_root = install_root.resolve()
    sys.path.insert(0, str(install_root))
    old_mode = os.environ.get("FWMIGRATE_NATIVE_MODE")
    os.environ["FWMIGRATE_NATIVE_MODE"] = "required"
    from fwmigrate.native_runtime import load_extension

    results = []
    try:
        for module_name in native_extension_modules():
            module = load_extension(module_name, feature=_FEATURES.get(module_name))
            if module is None:
                raise ImportError("native extension unavailable")
            results.append(_validate_module(module, module_name, install_root))
    except Exception as exc:
        module_name = native_extension_modules()[len(results)]
        raise RuntimeError(f"Native runtime verification failed for {module_name}: {type(exc).__name__}") from exc
    finally:
        if old_mode is None:
            os.environ.pop("FWMIGRATE_NATIVE_MODE", None)
        else:
            os.environ["FWMIGRATE_NATIVE_MODE"] = old_mode
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--install-root",
        type=Path,
        help="Python installation root containing fwmigrate (defaults to the imported package tree).",
    )
    args = parser.parse_args(argv)
    try:
        if args.install_root is None:
            package = importlib.import_module("fwmigrate")
            install_root = Path(package.__file__).resolve().parent.parent
        else:
            install_root = args.install_root
        results = verify_native_runtime(install_root)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, "count": len(results), "modules": results}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
