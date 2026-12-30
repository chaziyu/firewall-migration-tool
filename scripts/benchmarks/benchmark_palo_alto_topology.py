"""Repeatable offline benchmark for PAN-OS parse, topology, preview, and Excel."""

from __future__ import annotations

import argparse
import json
from io import BytesIO
from pathlib import Path
from statistics import median
from time import perf_counter
import tracemalloc
import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.pipeline import build_derived_views
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FIXTURES = (
    ROOT / "tests/fixtures/palo_alto/all_targets_explicit.xml",
    ROOT / "tests/fixtures/palo_alto/integrated_panorama.xml",
)


def scaled_source(path: Path, extra_interfaces: int) -> tuple[str, int]:
    source = path.read_text(encoding="utf-8")
    if extra_interfaces <= 0:
        return source, 0
    root = ET.fromstring(source)
    ethernet = root.find("./devices/entry/network/interface/ethernet")
    if ethernet is None:
        return source, 0
    existing = {entry.get("name") for entry in ethernet.findall("entry")}
    suffix = 1
    for _ in range(extra_interfaces):
        while f"ethernet9/{suffix}" in existing:
            suffix += 1
        name = f"ethernet9/{suffix}"
        existing.add(name)
        entry = ET.SubElement(ethernet, "entry", {"name": name})
        ET.SubElement(entry, "layer3")
        suffix += 1
    return ET.tostring(root, encoding="unicode"), extra_interfaces


def measure(label, operation, repeats: int) -> tuple[list[float], int, int]:
    operation()  # warm the parser, imports, and caches
    samples: list[float] = []
    max_peak = 0
    output_bytes = 0
    for _ in range(repeats):
        tracemalloc.start()
        started = perf_counter()
        result = operation()
        samples.append((perf_counter() - started) * 1000)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        max_peak = max(max_peak, peak)
        if isinstance(result, BytesIO):
            output_bytes = max(output_bytes, result.tell())
        elif isinstance(result, (bytes, bytearray)):
            output_bytes = max(output_bytes, len(result))
    ordered = sorted(samples)
    print(
        f"{label}: median_ms={median(samples):.3f} "
        f"range_ms={ordered[0]:.3f}..{ordered[-1]:.3f} "
        f"peak_traced_bytes={max_peak} output_bytes={output_bytes}"
    )
    return samples, max_peak, output_bytes


def benchmark(path: Path, repeats: int, extra_interfaces: int) -> None:
    source, actual_extra_interfaces = scaled_source(path, extra_interfaces)
    reporter = PaloAltoSourceReporter()
    config = build_panos_config(source)
    derived = build_derived_views(config)
    analysis = reporter.analyze_source(source)
    preview = reporter.build_preview(analysis)
    topology_count = len(derived.interface_topology)
    object_counts = preview.get("object_counts", {})
    print(
        f"fixture={path.relative_to(ROOT)} input_bytes={len(source.encode())} "
        f"interfaces={len(config.interfaces) + len(config.interface_units)} "
        f"topology_rows={topology_count} source_rows={len(config.source_inventory)} "
        f"preview_interface_rows={len(preview.get('sections', {}).get('interface_topology', ()))} "
        f"object_interface_count={object_counts.get('interfaces')} repeats={repeats} "
        f"extra_interfaces={actual_extra_interfaces}"
    )
    measure("parse", lambda: build_panos_config(source), repeats)
    measure("topology", lambda: build_interface_topology_for_benchmark(config), repeats)
    measure("web_preview", lambda: reporter.build_preview(analysis), repeats)
    measure("preview_json_serialization", lambda: json.dumps(preview, separators=(",", ":")).encode("utf-8"), repeats)
    for profile in ("fast", "full"):
        def export(profile=profile):
            output = BytesIO()
            reporter.export_excel(analysis, output, profile=profile)
            return output

        measure(f"excel_{profile}", export, repeats)


def build_interface_topology_for_benchmark(config):
    from fwmigrate.vendors.palo_alto.relationships.topology import build_interface_topology

    return build_interface_topology(config)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", nargs="*", type=Path, default=DEFAULT_FIXTURES)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--extra-interfaces", type=int, default=500)
    args = parser.parse_args()
    if args.repeats < 1 or args.extra_interfaces < 0:
        parser.error("--repeats must be positive and --extra-interfaces non-negative")
    for path in args.fixtures:
        benchmark(path.resolve(), args.repeats, args.extra_interfaces)


if __name__ == "__main__":
    main()
