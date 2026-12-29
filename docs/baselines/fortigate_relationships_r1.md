# FortiGate relationships R1 — partial static audit

**Gate: HOLD.** No production changes. Pinned baseline: `4d899ccde5963e5feed37eec959d1dae5cddcc9b`. The adjacent inventory records 67 ReferenceKind declarations, rule/registration lines, definitions and reference access in six core files with blob SHAs and line numbers. It is not a complete semantic inventory.

## Findings verified against baseline

- `relationships/references/models.py`: scoped first-target storage and duplicate sets coexist with legacy VDOM buckets. Unknown scope is skipped at registration. R3 must preserve ambiguity and legacy view behavior while retaining all candidate occurrences.
- `relationships/references/index.py`: SD-WAN members and health checks are registered by VDOM and child name/ID; SLA resolution is specialized. Managed-switch ID/name/serial aliases and switch-ID-separated port keys need parent-aware parity.
- `relationships/references/broken.py`: status cache keys are (scope, name, kinds). Failed resolve_any calls lookup again to distinguish ambiguity. Callback receives (VDOM, name) before resolution, without full source identity. Preserve special rules and ordering.
- `source_report.py` and `derived.py`: parse, extract, derive once, validate with derived views. Preview and Excel retain the same result. DerivedViews shares its reference index with broken-reference detection, interface/switch topology, NAT and VPN. FSSO evidence independently scans groups and policies.
- `relationships/address_bindings.py`: _CONFIG_CACHE strongly retains last config; conservative ambiguity/cycle/depth and policy interface proof must remain intact.
- `where_used.py`: VDOM + NUL + name graph IDs, addrgrp_member/vipgrp_member edges, application-derived cache. Existing root fallback is current behavior, not a proposed scope policy.
- `policy_lookup.py`: bare group names in VDOM-keyed bundles, group_membership/vip_membership edges and separate IP indexes. Graph semantics are not yet proven equivalent.
- `src/fwmigrate/analysis/objects/reference_graph.py`: existing native graph supports forward/reverse access, traversal, cycles and memory reporting; reuse where appropriate.

## Unclosed R1 requirements

1. Complete repository-wide consumer, conditional rule, specialized resolver and source identity inventory.
2. Record interpreter, native build fingerprint, deterministic synthetic fixtures and runtime fingerprints (scope/parent/alias/cycle, callback, topology, VIP/FSSO, Web/Excel, conversion).
3. Add dedicated relationship benchmark, baseline tests and 1x/2x/4x/8x cold/warm stage timings, work/edge counts, cache/graph builds and peak memory.
4. Reproduce baseline from pinned revision, record results and investigate failures before R2.

Existing execution commands (not run in this session):

```bash
python -m pip install -e ".[dev,collection]"
python scripts/build/build_native_exts.py
python scripts/build/verify_native_runtime.py --install-root src
python -m pytest tests/vendors/fortigate -q
python -m pytest tests/analysis/test_reference_graph.py -q
python -m scripts.benchmarks.fortigate_extraction_snapshot --output /tmp/fortigate_extraction_snapshot.json
python -m scripts.benchmarks.benchmark_fortigate_topology_scaling --warmup 2 --repeat 7 --output /tmp/fortigate_topology_metrics.json
```

GitHub source reads/writes available; local checkout failed DNS resolution and full regression workflow dispatch is unavailable. Historical extraction acceptance is not a new relationship baseline. No runtime fingerprints, test results or metrics fabricated. R1 is incomplete; R2–R10 not started. Keep model/extraction and main unchanged.
