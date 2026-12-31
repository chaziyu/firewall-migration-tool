"""Capture legacy FortiGate on_reference callback order for the R5 fixtures."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import types

from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from scripts.benchmarks.fortigate_relationships_snapshot import DEFAULT_FIXTURES


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
LEGACY_SOURCE_PATH = "src/fwmigrate/vendors/fortigate/relationships/references/broken.py"
DEFAULT_REVISION = "7ffcee807a86f9455c14f08b2f6959923e53fc6a"
DEFAULT_OUTPUT = REPOSITORY_ROOT / "scripts/benchmarks/baselines/fortigate_relationships_r5_legacy_callbacks.json"


def _fixture_source(name: str) -> str:
    if name == "r1-managed-switch-topology":
        from scripts.benchmarks.benchmark_fortigate_topology_scaling import make_source

        return make_source(5).replace(
            'set name "bench-switch-0004"', 'set name "bench-switch-0000"', 1,
        ) + '''
config firewall addrgrp
    edit "R1-CYCLE-A"
        set member "R1-CYCLE-B"
    next
    edit "R1-CYCLE-B"
        set member "R1-CYCLE-A"
    next
end
'''
    return (REPOSITORY_ROOT / "tests/fixtures/fortigate" / name).read_text(encoding="utf-8")


def capture(revision: str) -> dict[str, object]:
    source = subprocess.check_output(
        ["git", "-C", str(REPOSITORY_ROOT), "show", f"{revision}:{LEGACY_SOURCE_PATH}"],
        text=True,
    )
    legacy = types.ModuleType(
        "fwmigrate.vendors.fortigate.relationships.references._r4_legacy_broken"
    )
    legacy.__package__ = "fwmigrate.vendors.fortigate.relationships.references"
    exec(compile(source, LEGACY_SOURCE_PATH, "exec"), legacy.__dict__)

    fixtures = {}
    for name in DEFAULT_FIXTURES:
        with parse_fortigate_config(_fixture_source(name)) as tree:
            config = extract_fortigate_config(tree).config
        callbacks: list[list[str | None]] = []
        legacy.collect_broken_references(
            config,
            on_reference=lambda vdom, reference: callbacks.append([vdom, reference]),
        )
        fixtures[name] = callbacks
    return {"schema_version": 1, "legacy_revision": revision, "fixtures": fixtures}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", default=DEFAULT_REVISION)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = capture(args.revision)
    args.output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({name: len(items) for name, items in payload["fixtures"].items()}, sort_keys=True))


if __name__ == "__main__":
    main()
