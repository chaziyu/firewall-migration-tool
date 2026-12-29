"""Inventory the current FortiGate extraction and coverage boundaries.

The probe uses synthetic CLI only. It observes handler call paths without
changing the production extractor. Run with --output or --check.
"""

from __future__ import annotations

import argparse
import importlib
import inspect
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import get_args

from pydantic import BaseModel

from fwmigrate.vendors.fortigate.extraction.coverage import (
    build_typed_source_identity_index,
    build_typed_source_inventory,
    find_typed_source_object,
)
from fwmigrate.vendors.fortigate.extraction.registry import BINDINGS, SOURCE_ONLY_PATHS, TYPED_SOURCE_SPECS
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.section_registry import SECTION_REGISTRY

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "docs/architecture/fortigate_extraction_inventory.json"
EXCEPTIONS = {
    "system automation-action http-headers": "automation.stitch:extract_automation (presence-only child evidence)",
}


def _probe_source(path, specs):
    if path == "system session-ttl port":
        return 'config system session-ttl\n config port\n  edit 1\n   set comments synthetic\n  next\n end\nend'
    chain = []
    while path:
        chain.append(path)
        parents = [candidate for candidate in specs if path.startswith(candidate + " ")]
        path = max(parents, key=len) if parents else ""
    chain.reverse()
    lines = []
    for index, path in enumerate(chain):
        suffix = path if index == 0 else path[len(chain[index - 1]) + 1:]
        lines.append("config " + suffix)
        if specs[path].object_field is not None:
            lines.append('edit "1"')
        lines.append("set comments synthetic")
    for path in reversed(chain):
        if specs[path].object_field is not None:
            lines.append("next")
        lines.append("end")
    return "\n".join(lines)


def _handler_paths(specs, multi_paths):
    observed = defaultdict(set)

    def profile(frame, event, arg):
        if event != "call" or frame.f_code.co_name not in (
            "evaluate_edit", "evaluate_edit_sequence", "evaluate_config",
        ) or not frame.f_globals.get("__name__", "").endswith("extraction.evaluation"):
            return
        path = frame.f_locals["section_path"]
        caller = frame.f_back
        stack = []
        while caller:
            module = caller.f_globals.get("__name__", "")
            if module.endswith(".extraction.extractor"):
                break
            if ".extraction." in module and not module.endswith((
                ".binding", ".common", ".evaluation", ".section_index", ".source_inventory",
            )):
                stack.append(module.split(".extraction.", 1)[1] + ":" + caller.f_code.co_name)
            caller = caller.f_back
        if stack:
            observed[path].add(tuple(reversed(stack)))

    previous = sys.getprofile()
    try:
        sys.setprofile(profile)
        for path in specs:
            result = extract_fortigate_config(parse_fortigate_config(_probe_source(path, specs)))
            inventory = build_typed_source_inventory(result.config, source_paths={path})
            identities = build_typed_source_identity_index(inventory)
            records = [record for record in result.source_objects if record.source_path == path]
            if not records or any(
                find_typed_source_object(identities, record) is None
                and not (path in multi_paths and record.identity in identities)
                for record in records
            ):
                raise ValueError(f"Synthetic source identity did not match typed coverage: {path}")
    finally:
        sys.setprofile(previous)
    return observed


def _model_types(annotation):
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return (annotation,)
    return tuple(model for arg in get_args(annotation) for model in _model_types(arg))


def _identity_type(spec):
    models = (FortiGateConfig,)
    for field in (*spec.config_path, *spec.nested_fields):
        models = tuple(dict.fromkeys(
            child for model in models if field in model.model_fields
            for child in _model_types(model.model_fields[field].annotation)
        ))
    if spec.object_field is None:
        return "config-level or parent-selected"
    types = sorted({str(model.model_fields[spec.object_field].annotation)
                    for model in models if spec.object_field in model.model_fields})
    return " | ".join(types) or "mapping or native source key"


def _edit_mode(spec, handlers):
    if spec.nested_fields:
        return "nested within parent"
    sources = []
    for stack in handlers:
        for handler in stack[-1:]:
            module, _, name = handler.partition(":")
            if module == "selected_sections.registry":
                return "inline specialised"
            if not name or " (" in name:
                continue
            target = importlib.import_module("fwmigrate.vendors.fortigate.extraction." + module)
            function = getattr(target, name, None)
            if function is not None:
                sources.append(inspect.getsource(function))
    text = "\n".join(sources)
    if "iter_grouped_section_edits" in text or "extract_named_or_numbered_edits" in text:
        return "grouped edits in source order"
    if "iter_section_edits" in text:
        return "individual edits in source order"
    return "config-level or specialised"


def build_inventory():
    specs = {}
    for spec in TYPED_SOURCE_SPECS:
        specs.setdefault(spec.source_path, spec)
    if set(specs) | SOURCE_ONLY_PATHS != set(SECTION_REGISTRY):
        raise ValueError("Primitive schemas and typed coverage paths differ")
    multi_paths = {path for binding in BINDINGS for path, _ in binding.multi_projection_paths}
    handlers = _handler_paths(specs, multi_paths)
    rows = []
    for spec in sorted(TYPED_SOURCE_SPECS, key=lambda item: (item.source_path, item.inventory_order)):
        path = spec.source_path
        schema = SECTION_REGISTRY[path]
        observed = sorted(handlers.get(path, ()))
        if not observed and path not in EXCEPTIONS:
            raise ValueError(f"No typed handler observed for {path}")
        rows.append({
            "source_path": path,
            "primitive_fields": {
                "scalar": sorted(schema.scalar_fields),
                "list": sorted(schema.list_fields),
                "integer": sorted(schema.integer_fields),
                "integer_list": sorted(schema.integer_list_fields),
            },
            "handler_paths": observed or [[EXCEPTIONS[path]]],
            "destination": ".".join((*spec.config_path, *spec.nested_fields)),
            "object_field": spec.object_field,
            "object_field_type": _identity_type(spec),
            "parent_fields": spec.parent_fields,
            "root_filter": [spec.filter_field, spec.filter_value] if spec.filter_field else None,
            "child_filter": [spec.child_filter_field, spec.child_filter_value] if spec.child_filter_field else None,
            "nested": bool(spec.nested_fields),
            "edit_mode": _edit_mode(spec, observed),
            "coverage_probe": "matched synthetic source identity",
        })
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    content = json.dumps(build_inventory(), indent=2, ensure_ascii=True) + "\n"
    if args.check:
        if args.output.read_text(encoding="utf-8") != content:
            raise SystemExit("FortiGate extraction inventory is out of date")
        print("FortiGate extraction inventory matches")
    else:
        args.output.write_text(content, encoding="utf-8")
        print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
