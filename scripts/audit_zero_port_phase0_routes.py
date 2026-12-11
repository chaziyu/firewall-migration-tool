"""Write the current Flask API route inventory for the Zero-Port Phase 0 audit."""

from __future__ import annotations

import csv
from pathlib import Path

from fwmigrate.web import create_app


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    output = root / "docs" / "architecture" / "zero_port_phase0_http_routes.csv"
    output.parent.mkdir(parents=True, exist_ok=True)

    app = create_app({"TESTING": True, "WEB_MODE": "public"})
    routes = []
    for rule in app.url_map.iter_rules():
        if "/api/" not in rule.rule:
            continue
        methods = sorted(set(rule.methods or ()) - {"HEAD", "OPTIONS"})
        routes.append((rule.rule, ",".join(methods), rule.endpoint))

    with output.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(("path", "methods", "endpoint"))
        writer.writerows(sorted(routes))

    print(f"Wrote {len(routes)} API routes to {output.relative_to(root)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
