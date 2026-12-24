"""Measure static web artifact sizes and Python browser-profile startup overhead."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))


def _classify_artifact(rel_posix: str) -> str:
    if rel_posix.startswith("runtime/") or "/pyodide/" in rel_posix:
        return "runtime"
    if rel_posix.startswith("packages/") or rel_posix.endswith("pure-packages.zip"):
        return "packages"
    if rel_posix.startswith("engine/") or rel_posix.endswith("application.zip"):
        return "engine"
    if rel_posix.startswith("assets/") or rel_posix.startswith("fonts/"):
        return "frontend_assets"
    if rel_posix.startswith("browser-runtime-"):
        return "engine"
    return "root_metadata"


def measure_dist(dist_dir: Path) -> dict:
    if not dist_dir.exists():
        return {"exists": False, "path": str(dist_dir), "total_bytes": 0, "file_count": 0, "tiers": {}}

    tiers: dict[str, dict[str, int]] = {}
    total_bytes = 0
    file_count = 0
    largest: list[dict[str, object]] = []

    for path in sorted(dist_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(dist_dir).as_posix()
        size = path.stat().st_size
        tier = _classify_artifact(rel)
        bucket = tiers.setdefault(tier, {"bytes": 0, "files": 0})
        bucket["bytes"] += size
        bucket["files"] += 1
        total_bytes += size
        file_count += 1
        largest.append({"path": rel, "bytes": size})

    largest.sort(key=lambda item: -int(item["bytes"]))
    return {
        "exists": True,
        "path": str(dist_dir),
        "total_bytes": total_bytes,
        "file_count": file_count,
        "tiers": tiers,
        "largest_files": largest[:15],
    }


def measure_flask_startup(*, browser_runtime: bool) -> dict:
    os.environ["FWMIGRATE_NATIVE_MODE"] = "off"
    start = time.perf_counter()
    from fwmigrate.web import create_app

    import_ms = (time.perf_counter() - start) * 1000.0
    app_start = time.perf_counter()
    app = create_app(
        {
            "WEB_MODE": "public",
            "ALLOWED_HOSTS": ["localhost"],
            "REQUIRE_WEB_AUTH": False,
            "BROWSER_RUNTIME": browser_runtime,
        }
    )
    create_app_ms = (time.perf_counter() - app_start) * 1000.0
    route_count = sum(1 for _ in app.url_map.iter_rules())
    return {
        "browser_runtime": browser_runtime,
        "import_ms": round(import_ms, 2),
        "create_app_ms": round(create_app_ms, 2),
        "route_count": route_count,
    }


def _format_bytes(num: int) -> str:
    return f"{num:,} B ({num / (1024 * 1024):.2f} MiB)"


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark static web artifact and Flask startup.")
    parser.add_argument("--dist", type=Path, default=ROOT / "dist-web", help="Path to dist-web directory.")
    parser.add_argument("--save", type=Path, default=None, help="Save JSON measurement report to path.")
    parser.add_argument("--compare", type=Path, default=None, help="Compare against a saved baseline JSON.")
    parser.add_argument("--skip-flask", action="store_true", help="Skip Flask create_app timing.")
    args = parser.parse_args()

    result: dict = {
        "dist": measure_dist(args.dist),
    }
    if not args.skip_flask:
        result["flask_startup"] = {
            "default": measure_flask_startup(browser_runtime=False),
            "browser_runtime": measure_flask_startup(browser_runtime=True),
        }

    dist = result["dist"]
    if dist["exists"]:
        print(f"Artifact: {dist['path']}")
        print(f"  Total: {_format_bytes(dist['total_bytes'])} across {dist['file_count']} files")
        for tier, info in sorted(dist["tiers"].items()):
            print(f"  - {tier:16s}: {_format_bytes(info['bytes'])} ({info['files']} files)")
    else:
        print(f"Artifact not found: {dist['path']}")

    if "flask_startup" in result:
        for mode, stats in result["flask_startup"].items():
            print(
                f"Flask ({mode}): create_app={stats['create_app_ms']:.2f} ms, "
                f"import={stats['import_ms']:.2f} ms, routes={stats['route_count']}"
            )

    if args.compare and args.compare.exists():
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        base_total = int(baseline.get("dist", {}).get("total_bytes", 0))
        if base_total and dist["exists"]:
            delta = dist["total_bytes"] - base_total
            pct = (delta / base_total) * 100.0
            print(f"Delta vs baseline: {delta:+,} B ({pct:+.1f}%)")

    if args.save:
        args.save.parent.mkdir(parents=True, exist_ok=True)
        args.save.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"Saved baseline: {args.save}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
