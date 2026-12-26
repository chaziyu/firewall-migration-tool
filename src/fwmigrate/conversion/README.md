# Unified Offline Conversion Architecture

This package implements a single, support-first, scope-aware offline conversion engine shared by all six supported directional firewall conversion pairs without introducing a vendor-neutral firewall IR.

## Supported conversion pairs

- `fortigate_to_palo_alto` (FortiGate → PAN-OS 11.1 `.set`)
- `palo_alto_to_fortigate` (PAN-OS → FortiGate 7.4.6 Central NAT `.conf`)
- `cisco_asa_to_fortigate` (Cisco ASA → FortiGate 7.4.6 Central NAT `.conf`)
- `cisco_asa_to_palo_alto` (Cisco ASA → PAN-OS 11.1 `.set`)
- `checkpoint_to_fortigate` (Check Point R81 → FortiGate 7.4.6 Central NAT `.conf`)
- `checkpoint_to_palo_alto` (Check Point R81 → PAN-OS 11.1 `.set`)

All pairs produce **offline candidate exports** (`offline_only=True`, `offline_candidate=True`, `destination_verified=False`). Read Config and source reporting remain independent of conversion.

## Shared pipeline

```text
Existing Native Source Analysis (L1 AnalysisCache)
    -> Supported Scope Filter & Candidate Selection (L2 ConversionCache)
    -> Unit Fingerprint Resolution (L3 ConversionCache)
    -> Execute Missing or Dirty Capability Handlers Only
    -> Cross-Family Validation & Native Rendering
    -> Retained Session & Output (L4 ConversionCache)
    -> Export (zero semantic conversion, bound to exact revision)
```

## Shared modules

- `engine.py` — Single `ConversionEngine` orchestrating scope resolution, L3 unit execution, recursive mapping patches (`None` deletes keys), revision concurrency checks, and zero-conversion exports.
- `contracts.py` — Unified `ConversionCapability`, `UnitContext`, `UnitResult`, `AssembledOutput`, `ConversionOutput`, `ConversionSession`, and `ConversionPairProvider` contracts.
- `registry.py` — Single `ConversionPairRegistry` (`conversion_pairs`).
- `builtin.py` — Single `register_builtin_conversion_pairs()` entry point.
- `dependencies.py` — Scope validation, topological capability ordering, explicit mapping-key matching, and deterministic fingerprinting.
- `cache.py` — Bounded, session-isolated, LRU+TTL+byte-budget in-memory cache (L2 scope, L3 converted `UnitResult`, L4 sessions).
- `artifact.py` — Canonical SHA-256 fingerprinting (handles dataclasses, enums, sets, tuples, bytes, and tuple-key dicts) and command digest helpers.
- `asa_provider.py` / `checkpoint_provider.py` — Shared scoped unit helpers for ASA and Check Point pairs (no fallback to legacy full planners).

## Unified API

All pairs share one API surface in `src/fwmigrate/web_api/conversion.py`:

- `GET /api/conversion/pairs`
- `POST /api/conversion`
- `PATCH /api/conversion/<conversion_id>`
- `GET /api/conversion/<conversion_id>/result`
- `GET /api/conversion/<conversion_id>/export?revision=<n>&format=commands|bundle|report`
- `DELETE /api/conversion/<conversion_id>`

See [`docs/architecture/migration.md`](../../../docs/architecture/migration.md) for architectural boundaries and cache semantics.
