# FortiGate relationship architecture

This document tracks ownership boundaries and temporary module aliases during the relationship-layer refactor. Relationship results describe configured source state and evidence. They do not establish traffic reachability or policy permission.

## Module ownership

| Responsibility | Canonical module | Current role |
|---|---|---|
| Reference contracts, candidate index and compatibility projections | `relationships/references/models.py` | Owns `ReferenceKey`, typed result/status contracts and the candidate store; legacy views remain for identified consumers. |
| Ownership and reference visibility | `relationships/references/scope.py` | Canonical `reference_scope_for()` and `owned_vdom()` implementations. |
| Typed resolution | `relationships/references/resolver.py` | Resolves by exact scope, allowed kinds and optional parent identity. |
| FortiOS predefined references | `relationships/references/predefined.py` | Recognizes current built-in selectors and service catalogue entries. |
| Candidate registration | `relationships/references/registration.py` | Canonical registration path for typed collections, family-aware targets, SD-WAN children and managed-switch aliases/ports. |
| Compatibility entry point and domain-specific resolvers | `relationships/references/index.py` | Re-exports the canonical builder and retains feature-specific resolver adapters. |
| Broken-reference occurrence rules and findings | `relationships/references/broken.py` | Existing implementation retained until R5/R7. |
| Interface and VPN topology | `relationships/topology/interfaces.py` | Moved mechanically in R2. |
| Managed-switch topology | `relationships/topology/managed_switches.py` | Moved mechanically in R2. |
| SD-WAN member-to-zone resolution | `relationships/topology/sdwan.py` | Moved in R2; current member/rule/health/topology row formatters remain in `relationships/sdwan.py`. |
| FSSO-to-user-group-to-policy evidence | `relationships/identity.py` | Moved from `derived.py` in R2. |
| Derived-view orchestration and public contract | `derived.py` | Builds and exposes the existing `DerivedViews` fields. |

The intended import direction is model/common → relationship contracts and rules → topology and derived projections → report consumers. Relationship modules do not import Web or Excel builders. `where_used.py` and `policy_lookup.py` retain their separate graph semantics until R5/R9 prove equivalence.

## Temporary compatibility exports

The following old paths are thin imports of the canonical implementation. They contain no duplicate logic and stay callable until the R9 consumer audit:

- `relationships/interface_topology.py` → `relationships/topology/interfaces.py`
- `relationships/managed_switch_topology.py` → `relationships/topology/managed_switches.py`
- `relationships/sdwan.py:resolve_sdwan_member_zone` → `relationships/topology/sdwan.py`

`derived.py` continues to expose the imported `FSSOGroupEvidence` class name for source compatibility; the builder is now owned by `relationships/identity.py`.

`relationships/references/models.py` continues to re-export `reference_scope_for()` and `owned_vdom()` for older imports. Internal callers use `relationships/references/scope.py`. `ReferenceIndex.objects`, `scoped_objects`, `duplicate_keys`, `scoped_duplicates` and `duplicates` remain compatibility projections for the current index, broken-reference and validation consumers; canonical resolution reads the key-to-candidate maps. Their stable snapshot fields remain unchanged.

## Phase record

- **R1 — PASS:** inventory, native baseline, semantic/output snapshot and 1x/2x/4x/8x benchmark are recorded in `docs/baselines/fortigate_relationships_r1.md` and the adjacent R1 JSON artifacts.
- **R2 — PASS:** interface, managed-switch and SD-WAN member-to-zone implementations each have one canonical owner; old module paths are thin compatibility imports. FSSO evidence moved to `relationships/identity.py`, while the `DerivedViews` shape and imported `derived.FSSOGroupEvidence` name remain intact. The pinned R1 snapshot passed across relationship evidence and Web/Excel/conversion fingerprints. The complete FortiGate suite passed (556 tests, 21 subtests); Ruff, compileall, documentation audit and backend structure audit passed, with no parse errors or FortiGate relationship cycle witnesses.

  The R1 benchmark harness was run twice with its default 1x/2x/4x/8x and group depth/fan-out workloads (2 warmups and 7 measured runs per case). Median warm-stage ratios against R1 were 0.915 and 0.945 across the two runs. Isolated regressions over 5% moved between different stages and remained under 0.2 ms absolute; no repeatable slowdown appeared. These short stage timings are noisy and are recorded as a sanity check, not an algorithmic performance claim.
- **R3 — PASS:** `ReferenceKey` separates visibility scope from optional `FGSourceIdentity` parent identity. Typed `ResolutionStatus` and `ReferenceResolution` preserve resolved, missing, ambiguous and scope-unverified outcomes. Candidate occurrences remain distinct when identities collide; unavailable identities remain explicit as `None`. The resolver preserves exact VDOM/global visibility, family-specific kinds, built-in precedence and legacy `get()`, `lookup()` and `resolve_any*()` return contracts. SD-WAN members and managed-switch ports now carry parent identities built from their native source paths/keys. Parentless legacy queries retain prior ambiguity behavior. Both pinned extraction and relationship snapshots match. The full FortiGate suite passed (562 tests, 21 subtests); Ruff, compileall and documentation audit passed, and the backend audit found no parse errors or reference-layer cycles.
- **R4 — PASS:** Candidate construction now lives in `relationships/references/registration.py`; `references/index.py` re-exports its builder and keeps feature-specific resolver adapters. Registration stays explicit for uniform collections and retains the address-family, external-address, IPv4 multicast, DLP dependency, Internet Service, interface ownership, SD-WAN parent and managed-switch alias/port rules. Candidate identities, keys, duplicate occurrence counts and aliases match the R1 snapshots on all five fixtures. The current static inventory finds all 66 indexed kinds and keeps `SDWAN_HEALTH_CHECK_SLA` classified as the parent-scoped special resolver. The full FortiGate suite passed (565 tests, 21 subtests); Ruff, compileall, documentation audit and backend structure audit passed. A targeted registration test also verifies the inventory generator scans the extracted module and that the legacy builder is the same function object.
