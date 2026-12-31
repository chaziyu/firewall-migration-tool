"""Build-time OpenAPI 3.1 schema and zero-dependency TypeScript contract generator.

Usage:
    python -m scripts.build.generate_openapi
    python -m scripts.build.generate_openapi --check
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "src" / "frontend" / "src" / "api" / "generated"
SCHEMA_PATH = OUT_DIR / "openapi.json"
TYPES_PATH = OUT_DIR / "api-types.ts"


def _ts_type(prop: dict[str, Any]) -> str:
    if "$ref" in prop:
        return prop["$ref"].rsplit("/", 1)[-1]
    if "anyOf" in prop:
        return " | ".join(_ts_type(p) for p in prop["anyOf"])
    if "oneOf" in prop:
        return " | ".join(_ts_type(p) for p in prop["oneOf"])
    t = prop.get("type")
    if t == "string":
        return "string"
    if t in {"integer", "number"}:
        return "number"
    if t == "boolean":
        return "boolean"
    if t == "null":
        return "null"
    if t == "array":
        item = _ts_type(prop.get("items") or {})
        return f"Array<{item}>"
    if t == "object":
        add = prop.get("additionalProperties")
        if isinstance(add, dict):
            return f"Record<string, {_ts_type(add)}>"
        return "Record<string, unknown>"
    return "unknown"


def render_typescript_types(schema: dict[str, Any]) -> str:
    lines = [
        "// Auto-generated from FastAPI app.openapi() by scripts/build/generate_openapi.py.",
        "// Do not edit manually.",
        "",
    ]
    schemas = (schema.get("components") or {}).get("schemas") or {}
    for name in sorted(schemas):
        obj = schemas[name]
        props = obj.get("properties") or {}
        required = set(obj.get("required") or ())
        lines.append(f"export interface {name} {{")
        for prop_name in sorted(props):
            opt = "" if prop_name in required else "?"
            ts = _ts_type(props[prop_name])
            lines.append(f"  {prop_name}{opt}: {ts};")
        if obj.get("additionalProperties") is True or not props:
            lines.append("  [key: string]: unknown;")
        lines.append("}")
        lines.append("")
    paths = sorted((schema.get("paths") or {}).keys())
    lines.append("export type ApiPath =")
    for p in paths:
        lines.append(f"  | '{p}'")
    lines.append(";")
    lines.append("")
    return "\n".join(lines)


def build_artifacts() -> tuple[str, str]:
    from fwmigrate.web_asgi import create_asgi_app

    app = create_asgi_app(config={"WEB_MODE": "local"})
    schema = app.openapi()
    schema_json = json.dumps(schema, sort_keys=True, indent=2) + "\n"
    ts_source = render_typescript_types(schema)
    return schema_json, ts_source


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if generated files are out of date.")
    args = parser.parse_args()

    schema_json, ts_source = build_artifacts()
    if args.check:
        if not SCHEMA_PATH.is_file() or SCHEMA_PATH.read_text(encoding="utf-8") != schema_json:
            raise SystemExit(f"Out of date: {SCHEMA_PATH}")
        if not TYPES_PATH.is_file() or TYPES_PATH.read_text(encoding="utf-8") != ts_source:
            raise SystemExit(f"Out of date: {TYPES_PATH}")
        print(f"OpenAPI and TypeScript contracts are up to date ({SCHEMA_PATH.name}, {TYPES_PATH.name}).")
        return 0

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    SCHEMA_PATH.write_text(schema_json, encoding="utf-8")
    TYPES_PATH.write_text(ts_source, encoding="utf-8")
    print(f"Wrote {SCHEMA_PATH} and {TYPES_PATH}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
