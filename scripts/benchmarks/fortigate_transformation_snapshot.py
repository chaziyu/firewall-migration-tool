"""Capture deterministic FortiGate source-transformation outputs.

The snapshot stores synthetic fixture names, source hashes, normalized semantic
views, their issues and stable fingerprints. Customer configuration data is not
read by this benchmark.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from scripts.benchmarks.fortigate_relationships_snapshot import _fingerprint, _plain


DEFAULT_FIXTURES = (
    "identity_authentication_full.conf",
    "multi_vendor_explicit.conf",
    "p0_edge_cases.conf",
    "p0_migration_critical.conf",
)
DEFAULT_EVIDENCE_FIXTURES = ("defaults-7.2.13.conf", "defaults-7.4.6.conf")


def _source_for(root: Path, name: str) -> str:
    if name in DEFAULT_EVIDENCE_FIXTURES:
        version = name.removeprefix("defaults-").removesuffix(".conf")
        base = (root / "tests/fixtures/fortigate/p0_migration_critical.conf").read_text(encoding="utf-8")
        return f"#config-version=FG100E-{version}-FW-build1762-260128\n" + base
    return (root / "tests/fixtures/fortigate" / name).read_text(encoding="utf-8")


def capture(root: Path, fixture_names: tuple[str, ...] = DEFAULT_FIXTURES) -> dict[str, Any]:
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    fixtures: dict[str, Any] = {}
    for name in fixture_names:
        source = _source_for(root, name)
        analysis = FortiGateSourceReporter().analyze_source(source)
        derived = analysis.derived
        views = {
            "effective_values": derived.effective_values,
            "nat": derived.nat,
            "central_nat": derived.central_nat,
            "vpn": derived.vpn,
            "services": derived.services,
            "broken_references": derived.broken_references,
        }
        normalized = _plain(views)
        fixtures[name] = {
            "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
            "transformation_outputs": normalized,
            "transformation_fingerprint": _fingerprint(normalized),
        }
    return {"schema_version": 1, "fixtures": fixtures}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--fixtures", nargs="*", default=list(DEFAULT_FIXTURES))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    payload = json.dumps(capture(args.root.resolve(), tuple(args.fixtures)), sort_keys=True, indent=2) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
