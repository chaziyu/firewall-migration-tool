"""Measure FortiGate relationship stages on deterministic 1x/2x/4x/8x inputs.

Includes an end-to-end mixed workload plus isolated address/policy, SD-WAN,
managed-switch, VDOM, nested-group depth and fan-out cases. A separate
synthetic FSSO projection scales groups, user groups and policy consumers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
from pathlib import Path
import statistics
import subprocess
import sys
import tracemalloc
from time import perf_counter
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.benchmarks.benchmark_fortigate_topology_scaling import (
    _peak_rss_bytes,
    _stats,
    make_source as make_switch_source,
)


class _GraphProbe:
    def __init__(self) -> None:
        self.values = {}
        self.cache_build_count = 0
        self.graph_build_count = 0

    def get_or_build_derived(self, *args):
        key, builder = args[:-1], args[-1]
        if key not in self.values:
            self.values[key] = builder()
            self.cache_build_count += 1
            if key[-1] == "fortigate.where_used.groups":
                self.graph_build_count += 1
        return self.values[key]


def make_source(root: Path, scale: int, group_shape: str = "mixed") -> str:
    if group_shape == "switch":
        return make_switch_source(8 * scale)
    if group_shape == "sdwan":
        lines = [make_switch_source(0), "config system sdwan", "    config members"]
        for index in range(8 * scale):
            lines.extend(
                (
                    f"        edit {index + 1}",
                    '            set interface "fl0-port1"',
                    '            set zone "bench-zone"',
                    "        next",
                )
            )
        lines.extend(
            (
                "    end",
                "    config zone",
                '        edit "bench-zone"',
                "        next",
                "    end",
                "end",
            )
        )
        return "\n".join(lines) + "\n"

    base = (root / "tests/fixtures/fortigate/p0_migration_critical.conf").read_text(
        encoding="utf-8"
    )
    lines = [base]
    object_count = 8 * scale
    if group_shape == "vdom":
        lines = ["config vdom"]
        for index in range(object_count):
            vdom = f"tenant-{index:04d}"
            lines.extend(
                (
                    f'    edit "{vdom}"',
                    "        config system interface",
                    '            edit "port1"',
                    "                set type physical",
                    "                set status up",
                    "            next",
                    "        end",
                    "        config firewall address",
                    '            edit "shared-address"',
                    "                set subnet 10.0.0.1 255.255.255.255",
                    "            next",
                    "        end",
                    "        config firewall addrgrp",
                    '            edit "shared-group"',
                    '                set member "shared-address"',
                    "            next",
                    "        end",
                    "        config firewall policy",
                    "            edit 1",
                    '                set srcintf "port1"',
                    '                set dstintf "port1"',
                    '                set srcaddr "shared-group"',
                    '                set dstaddr "shared-address"',
                    '                set service "ALL"',
                    '                set schedule "always"',
                    "                set action accept",
                    "            next",
                    "        end",
                    "    next",
                )
            )
        lines.append("end")
        return "\n".join(lines) + "\n"
    lines.append("config firewall address")
    for index in range(object_count):
        lines.extend(
            (
                f'    edit "bench-address-{index:04d}"',
                f"        set subnet 10.{(index // 250) % 250}.0.{(index % 250) + 1} 255.255.255.255",
                "    next",
            )
        )
    lines.append("end")
    lines.append("config firewall addrgrp")
    if group_shape == "fanout":
        members = " ".join(
            f'"bench-address-{index:04d}"' for index in range(object_count)
        )
        lines.extend(
            (
                '    edit "bench-group-0000"',
                f"        set member {members}",
                "    next",
            )
        )
    else:
        for index in range(object_count):
            members = [f'"bench-address-{index:04d}"']
            if index:
                members.append(f'"bench-group-{index - 1:04d}"')
            lines.extend(
                (
                    f'    edit "bench-group-{index:04d}"',
                    f"        set member {' '.join(members)}",
                    "    next",
                )
            )
    lines.append("end")
    if group_shape in {"depth", "fanout"}:
        return "\n".join(lines) + "\n"

    if group_shape == "address_policy":
        lines.append("config firewall policy")
        for index in range(object_count):
            lines.extend(
                (
                    f"    edit {1000 + index}",
                    f'        set name "bench-policy-{index:04d}"',
                    '        set srcintf "port1"',
                    '        set dstintf "port2"',
                    f'        set srcaddr "bench-group-{index:04d}"',
                    f'        set dstaddr "bench-address-{index:04d}"',
                    '        set service "TCP_443"',
                    '        set schedule "always"',
                    "        set action accept",
                    "    next",
                )
            )
        lines.append("end")
        return "\n".join(lines) + "\n"

    lines.append(make_switch_source(scale))
    lines.append("config firewall policy")
    for index in range(object_count):
        lines.extend(
            (
                f"    edit {1000 + index}",
                f'        set name "bench-policy-{index:04d}"',
                '        set srcintf "port1"',
                '        set dstintf "port2"',
                f'        set srcaddr "bench-group-{index if group_shape != "fanout" else 0:04d}"',
                f'        set dstaddr "bench-address-{index:04d}"',
                '        set service "TCP_443"',
                '        set schedule "always"',
                "        set action accept",
                "    next",
            )
        )
    lines.append("end")
    lines.append("config system sdwan")
    lines.append("    config members")
    for index in range(object_count):
        lines.extend(
            (
                f"        edit {index + 1}",
                '            set interface "port2"',
                '            set zone "bench-zone"',
                "        next",
            )
        )
    lines.extend(
        (
            "    end",
            "    config zone",
            '        edit "bench-zone"',
            "        next",
            "    end",
            "end",
        )
    )
    return "\n".join(lines) + "\n"


def _worker(
    root: Path, scale: int, warmup: int, repeat: int, group_shape: str
) -> dict[str, Any]:
    from fwmigrate.native_runtime import native_status
    from fwmigrate.source_reporting import SourceReportMetrics
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.extraction.result import ExtractionResult
    from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
    from fwmigrate.vendors.fortigate.model.identity.fsso import FGFSSOGroup
    from fwmigrate.vendors.fortigate.model.network.ipam import (
        FGIPAMPool,
        FGIPAMRule,
        FGSystemIPAM,
    )
    from fwmigrate.vendors.fortigate.model.identity.user import FGUserGroup
    from fwmigrate.vendors.fortigate.relationships.dependencies import (
        build_relationship_context,
    )
    from fwmigrate.vendors.fortigate.relationships.identity import (
        build_fsso_group_evidence,
    )
    from fwmigrate.vendors.fortigate.relationships.references.ipam import (
        build_ipam_pool_index,
        resolve_ipam_pool,
    )
    from fwmigrate.vendors.fortigate.relationships.topology.interfaces import (
        build_interface_topology,
    )
    from fwmigrate.vendors.fortigate.relationships.topology.context import build_topology_context
    from fwmigrate.vendors.fortigate.relationships.topology.managed_switches import (
        build_managed_switch_topology,
    )
    from fwmigrate.vendors.fortigate.relationships.references import (
        build_reference_index,
        collect_broken_references,
    )
    from fwmigrate.vendors.fortigate.relationships.vip_consumers import (
        vip_policy_references,
    )
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    from fwmigrate.vendors.fortigate.where_used import search_fortigate_where_used

    source = make_source(root, scale, group_shape)
    fsso_count = 8 * scale
    fsso_groups = [
        FGFSSOGroup(name=f"bench-fsso-{index:04d}", vdom="root")
        for index in range(fsso_count)
    ]
    user_groups = [
        FGUserGroup(
            name=f"bench-user-group-{index:04d}",
            vdom="root",
            members=[f"bench-fsso-{index:04d}"],
        )
        for index in range(fsso_count)
    ]
    fsso_policies = [
        FGFirewallPolicy(
            policy_id=5000 + index,
            name=f"bench-fsso-policy-{index:04d}",
            vdom="root",
            groups=[f"bench-user-group-{index:04d}"],
        )
        for index in range(fsso_count)
    ]
    fsso_config = FortiGateConfig(
        identity={"fsso_groups": fsso_groups, "user_groups": user_groups},
        firewall={"firewall_policies": fsso_policies},
    )
    fsso_extracted = ExtractionResult(fsso_config)
    fsso_references = build_reference_index(fsso_config, source_identities=fsso_extracted.model_identity_index)
    fsso_context = build_relationship_context(
        fsso_config, fsso_references, topology_context=build_topology_context(fsso_config),
        source_identities=fsso_extracted.model_identity_index,
    )
    ipam_count = 8 * scale
    ipam = FGSystemIPAM(
        vdom="root",
        pools=[FGIPAMPool(name=f"bench-pool-{index:04d}") for index in range(ipam_count)],
        rules=[
            FGIPAMRule(name=f"bench-ipam-rule-{index:04d}", pool=f"bench-pool-{index:04d}")
            for index in range(ipam_count)
        ],
    )
    reporter = FortiGateSourceReporter()
    names = (
        "reference_registration",
        "direct_resolution",
        "broken_projection",
        "interface_topology",
        "managed_switch_topology",
        "vip_reverse_projection",
        "where_used_reverse_query",
        "graph_memory_bytes",
        "web_projection",
        "fsso_evidence_projection",
        "ipam_pool_index_projection",
        "ipam_pool_linear_projection",
        "source_analysis",
        "analysis_plus_web_projection",
    )
    samples: dict[str, list[float]] = {name: [] for name in names}
    cold: dict[str, float] = {}
    counts: dict[str, int] = {}
    for iteration in range(warmup + repeat + 1):
        stage_metrics = SourceReportMetrics()
        analysis_started = perf_counter()
        analysis = reporter.analyze_source(source, metrics=stage_metrics)
        analysis_seconds = perf_counter() - analysis_started
        if iteration == 0:
            cold["analysis_seconds"] = analysis_seconds
            cold.update(
                {item.stage: item.duration_ms / 1000 for item in stage_metrics.stages}
            )

        config = analysis.extracted.config
        relationship_context = analysis.derived.relationship_context
        topology_context = analysis.derived.topology_context
        analysis_references = analysis.derived.references
        if relationship_context is None or topology_context is None:
            raise RuntimeError(
                "Source analysis did not retain its relationship contexts"
            )
        fsso_work_counts: dict[str, int] = {}
        started = perf_counter()
        fsso_evidence = build_fsso_group_evidence(
            fsso_config,
            fsso_references,
            fsso_context,
            work_counts=fsso_work_counts,
        )
        measurements = {
            "fsso_evidence_projection": perf_counter() - started,
            "source_analysis": analysis_seconds,
        }

        started = perf_counter()
        ipam_index = build_ipam_pool_index(ipam)
        indexed_ipam_results = [
            resolve_ipam_pool(ipam, rule.pool, index=ipam_index)
            for rule in ipam.rules
        ]
        measurements["ipam_pool_index_projection"] = perf_counter() - started

        started = perf_counter()
        linear_ipam_results = []
        for rule in ipam.rules:
            if not rule.pool:
                linear_ipam_results.append(None)
                continue
            matches = [pool for pool in ipam.pools if pool.name == rule.pool]
            linear_ipam_results.append(
                "MATCHED"
                if len(matches) == 1
                else "AMBIGUOUS"
                if len(matches) > 1
                else "Missing from source (backup may be incomplete)"
            )
        measurements["ipam_pool_linear_projection"] = perf_counter() - started
        if indexed_ipam_results != linear_ipam_results:
            raise AssertionError("Indexed IPAM pool results differ from the legacy selector")
        if iteration == 0:
            cold["fsso_evidence_projection_seconds"] = measurements[
                "fsso_evidence_projection"
            ]

        started = perf_counter()
        references = build_reference_index(config, source_identities=analysis.extracted.model_identity_index)
        measurements["reference_registration"] = perf_counter() - started

        keys = tuple(references.iter_visible_keys())
        started = perf_counter()
        for key in keys:
            references.lookup(key.kind, scope=key.scope, name=key.name)
        measurements["direct_resolution"] = perf_counter() - started

        started = perf_counter()
        broken = collect_broken_references(config, context=relationship_context)
        measurements["broken_projection"] = perf_counter() - started

        started = perf_counter()
        interface_topology = build_interface_topology(
            config,
            references=analysis_references,
            topology_context=topology_context,
        )
        measurements["interface_topology"] = perf_counter() - started

        started = perf_counter()
        switch_topology = build_managed_switch_topology(
            config,
            analysis_references,
            topology_context=topology_context,
        )
        measurements["managed_switch_topology"] = perf_counter() - started

        started = perf_counter()
        vip_consumers = vip_policy_references(
            config, analysis_references, relationship_context
        )
        measurements["vip_reverse_projection"] = perf_counter() - started

        graph_cache = _GraphProbe()
        started = perf_counter()
        used = search_fortigate_where_used(
            config,
            "bench-address-0000",
            derived_cache=graph_cache,
            cache_key=("r1", scale),
        )
        measurements["where_used_reverse_query"] = perf_counter() - started
        graph = graph_cache.values[("r1", scale, "fortigate.where_used.groups")]
        measurements["graph_memory_bytes"] = float(graph.memory_usage_bytes())

        started = perf_counter()
        preview = reporter.build_preview(analysis)
        measurements["web_projection"] = perf_counter() - started
        measurements["analysis_plus_web_projection"] = (
            measurements["source_analysis"] + measurements["web_projection"]
        )

        counts = {
            "reference_candidates": len(keys),
            "generated_addresses": sum(
                (address.name or "").startswith("bench-address-")
                for address in config.objects.addresses
            ),
            "generated_policies": sum(
                (policy.name or "").startswith("bench-policy-")
                for policy in config.firewall.firewall_policies
            ),
            "sdwan_members": sum(
                len(settings.members)
                for settings in (*config.network.sdwan_settings, *config.network.virtual_wan_links)
            ),
            "generated_groups": sum(
                group.name.startswith("bench-group-")
                for group in config.objects.address_groups
            ),
            "generated_group_depth": (
                1
                if group_shape == "fanout"
                else 8 * scale
                if group_shape in {"mixed", "address_policy", "depth"}
                else 0
            ),
            "generated_group_max_fanout": (
                8 * scale
                if group_shape == "fanout"
                else 2
                if group_shape in {"mixed", "address_policy", "depth"}
                else 0
            ),
            "generated_vdoms": len(
                {
                    address.vdom
                    for address in config.objects.addresses
                    if address.vdom is not None
                }
            ),
            "duplicate_occurrences": sum(1 for _ in references.iter_duplicates()),
            "direct_queries": len(keys),
            "broken_findings": len(broken),
            "interface_entries": len(interface_topology.interfaces),
            "vpn_entries": len(interface_topology.vpns),
            "managed_switch_ports": len(switch_topology.ports),
            "managed_switch_edges": len(switch_topology.edges),
            "vip_consumers": sum(len(ids) for ids in vip_consumers.values()),
            "where_used_matches": used["total_matches"],
            "where_used_graph_bytes": graph.memory_usage_bytes(),
            "where_used_graph_builds": graph_cache.graph_build_count,
            "where_used_derived_cache_builds": graph_cache.cache_build_count,
            "web_sections": len(preview.get("sections", {})),
            "analysis_relationship_context_builds": 1,
            "analysis_topology_context_builds": 1,
            "shared_context_consumer_calls": 4,
            "analysis_relationship_occurrences": len(relationship_context.occurrences),
            "fsso_groups": len(fsso_groups),
            "fsso_user_groups": len(user_groups),
            "fsso_firewall_policies": len(fsso_policies),
            "fsso_relationship_occurrences": len(fsso_context.occurrences),
            "fsso_evidence_groups": len(fsso_evidence),
            "fsso_policy_links": sum(len(item.policy_ids) for item in fsso_evidence),
            "fsso_work_counts": fsso_work_counts,
            "ipam_pools": len(ipam.pools),
            "ipam_rules": len(ipam.rules),
            "ipam_index_builds": 1,
            "ipam_pool_candidate_visits_indexed": len(ipam.pools),
            "ipam_pool_candidate_visits_linear": len(ipam.pools) * len(ipam.rules),
        }
        if iteration > warmup:
            for name in names:
                samples[name].append(measurements[name])

    tracemalloc.start()
    try:
        memory_analysis = reporter.analyze_source(source)
        reporter.build_preview(memory_analysis)
        python_current_bytes, python_peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    return {
        "scale": scale,
        "group_shape": group_shape,
        "configuration_bytes": len(source.encode("utf-8")),
        "warmups": warmup,
        "measured_runs": repeat,
        "cold_first_analysis_seconds": cold,
        "warm_stage_seconds": {
            name: _stats(values)
            for name, values in samples.items()
            if name != "graph_memory_bytes"
        },
        "warm_stage_samples_seconds": {
            name: values
            for name, values in samples.items()
            if name != "graph_memory_bytes"
        },
        "native_graph_memory_bytes": int(
            statistics.median(samples["graph_memory_bytes"])
        ),
        "python_current_traced_bytes": python_current_bytes,
        "python_peak_traced_bytes": python_peak_bytes,
        "peak_process_rss_bytes": _peak_rss_bytes(),
        "counts": counts,
        "native_runtime": native_status(),
    }


def _run_worker(
    root: Path, scale: int, warmup: int, repeat: int, group_shape: str = "mixed"
) -> dict[str, Any]:
    result = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--worker",
            "--root",
            str(root),
            "--scale",
            str(scale),
            "--warmup",
            str(warmup),
            "--repeat",
            str(repeat),
            "--group-shape",
            group_shape,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(
            f"Relationship benchmark failed at {scale}x: {result.stderr[-3000:]}"
        )
    return json.loads(result.stdout)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[2]
    )
    parser.add_argument("--scales", type=int, nargs="+", default=(1, 2, 4, 8))
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--repeat", type=int, default=7)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--scale", type=int, help=argparse.SUPPRESS)
    parser.add_argument(
        "--group-shape",
        choices=("mixed", "address_policy", "sdwan", "switch", "depth", "fanout", "vdom"),
        default="mixed",
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args()
    if args.warmup < 0 or args.repeat < 3:
        parser.error("--warmup must be nonnegative and --repeat at least 3")
    root = args.root.resolve()
    if args.worker:
        print(
            json.dumps(
                _worker(
                    root, args.scale or 1, args.warmup, args.repeat, args.group_shape
                ),
                separators=(",", ":"),
            )
        )
        return
    cases = {
        f"{scale}x": _run_worker(root, scale, args.warmup, args.repeat)
        for scale in args.scales
    }
    group_stress = {
        shape: {
            f"{scale}x": _run_worker(root, scale, args.warmup, args.repeat, shape)
            for scale in args.scales
        }
        for shape in ("depth", "fanout")
    }
    vdom_scaling = {
        f"{scale}x": _run_worker(root, scale, args.warmup, args.repeat, "vdom")
        for scale in args.scales
    }
    isolated_scaling = {
        shape: {
            f"{scale}x": _run_worker(root, scale, args.warmup, args.repeat, shape)
            for scale in args.scales
        }
        for shape in ("address_policy", "sdwan", "switch")
    }
    result = {
        "schema_version": 1,
        "workload": "p0_migration_critical plus fixed-shape address/group/policy/SD-WAN/switch workloads and a separate scaled FSSO projection",
        "source_revision": subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
        ).strip(),
        "working_tree_dirty": bool(
            subprocess.check_output(
                ["git", "-C", str(root), "status", "--porcelain"], text=True
            ).strip()
        ),
        "runtime": {
            "python": sys.version,
            "platform": platform.platform(),
            "machine": platform.machine(),
            "fixture_seed": None,
            "fixture_determinism": "synthetic names and addresses derived from scale; no random generator",
            "native_binary_sha256": {
                str(path.relative_to(root)): hashlib.sha256(
                    path.read_bytes()
                ).hexdigest()
                for path in sorted((root / "src/fwmigrate").rglob("*_native*.so"))
            },
        },
        "command": [sys.executable, *sys.argv],
        "cases": cases,
        "separate_group_depth_and_fanout_stress": group_stress,
        "separate_vdom_scaling": vdom_scaling,
        "isolated_scaling": isolated_scaling,
    }
    payload = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
