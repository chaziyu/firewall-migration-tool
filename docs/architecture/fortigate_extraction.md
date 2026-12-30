# FortiGate extraction architecture

## E1 baseline

The accepted model baseline is `4aadd43`. The root import is
`fwmigrate.vendors.fortigate.model.config.FortiGateConfig`. Its 14 domains and
162 collections are listed in [model architecture](fortigate_model_architecture.md).
Family variants share collections and retain their native path and discriminator.

The parser produces the tree. `SectionIndex` indexes it once. The command
evaluator applies primitive operations in source order. Extraction constructs
source models. Inventory and metadata remain separate from typed extraction.
Relationships, transforms and validation run after extraction.

## Inventory

[The generated inventory](fortigate_extraction_inventory.json) records all
379 registered native paths, their primitive field types, observed handler call
paths, domain destinations, ID fields and types, parent selectors and family
filters. The 191 nested projections do not necessarily have their own root
handler. A nested native section can also write a root collection, as with
session TTL ports. Automation HTTP headers use presence-only child evidence.

Run `python -m scripts.audits.audit_fortigate_extraction --check` to verify it.
The audit constructs synthetic CLI for every path, observes evaluation callers,
and checks that source identities match typed coverage. The probe exercises one
representative branch per path. Specialized branches still require their focused
tests. Regenerate without `--check` after a reviewed change.

Primitive schemas and typed coverage currently have the same 379 paths. Their
definitions have no duplicate paths. Certificate path aliases intentionally
project to the same collection with different store filters. Family-specific
paths share a collection with explicit family filters. A primitive schema alone
must never make an unsupported path typed. Arbitrary unknown paths remain
source-only and are retained by `capture_source_objects`.

## Shared source contracts

- `FGSourceIdentity` uses scope, native path, object key and parent keys.
  Global, named VDOM and unknown scope remain distinct. Interface ownership can
  differ from lexical scope.
- Grouped edits retain first occurrence order and apply later commands in order.
  Individual edits retain occurrence order. Inventory preserves each occurrence
  even when a typed object combines updates. Config-level and empty-section
  handling remain handler-specific.
- `SectionIndex.entries` and `source_entries` have distinct traversal ordering.
  Lookups currently use node names. Coverage matches full source identities.
- `source_model_kwargs` retains explicit/unset fields and sanitized raw extras.
  Specialized handlers retain their secret-presence rules. Inventory redaction
  is independent and applies to unknown sections too. No source values appear
  in the generated inventory or benchmark output.
- `CommandEvaluationCache` lives for one extraction. Individual and sequence
  keys are distinct. The tree is released in the extractor's `finally` block.
- Public entry points remain `extract_fortigate_config(tree, *, metrics=None)`
  and `ExtractionResult`. Report IDs and snapshot formats are independent.

## Regression fixtures

The generated probe is the per-path regression fixture. Focused behavior tests
live in `tests/vendors/fortigate/`, including `test_source_semantics.py`,
`test_source_pipeline_correctness.py`, `test_coverage.py`,
`test_source_only_support.py` and `test_address_family_collections.py`.
Source-only and nested unknown syntax are covered by `test_coverage.py` and
`test_extraction_baseline.py`. Security tests cover secret-presence and redaction.

The [synthetic snapshot](../baselines/fortigate_extraction_e1_snapshot.json)
fingerprints source identity and order, typed fields including internal context,
inventory, metadata, coverage, derived views, validation, Web, logical Excel
rows and conversion plans. Hashes use `PYTHONHASHSEED=0`. Native and Python
fallback outputs matched at E1. Compare with
`python -m scripts.benchmarks.fortigate_extraction_snapshot --output <file> --compare <baseline>`.

For per-path source and coverage fingerprints, add `--all-paths` and compare
with [the E1 path baseline](../baselines/fortigate_extraction_e1_paths.json).

## E2 domain ownership

Handlers live under `extraction/<domain>/`. Mixed modules were split by
destination, including software switches, DoS profiles and multicast records.
The temporary coordinator used the historical execution order during migration.
Shared primitives now live in `extraction/primitives.py` and
`extraction/evaluation.py`.

The E1 source-path fingerprints matched for all 379 paths after the moves.
A combined synthetic corpus also matched typed values, source order, coverage
and metadata. Public output snapshots matched. Desktop compilation targets
were updated to resolve the relocated modules.

## E3 callable contracts

Domain entry points use `extract_<objects>(index, config)` or
`extract_<feature>_settings` for settings. The configuration argument is the
owning domain. Nested helpers remain private. The static route and router
access-list handlers run in their original order. The public extraction entry
point still accepts the parsed tree.

## E4 shared primitives

`evaluation.py` adapts the authoritative command evaluator and owns the
run-scoped cache. Individual edits, edit sequences and config blocks have
separate cache keys. Nested runs restore the previous context on failure.

`primitives.py` owns grouped named or numbered edits, scoped settings with an
explicit list or tuple destination policy, numeric identity fallback and
secret-presence checks. `common.py` retains source context and model mapping.
Specialized IPsec, DLP and automation handlers retain their own semantics.
DLP and automation value maps use the shared source sanitization policy.

## E5 binding catalogue

The domain modules in `extraction/bindings/` own executable handlers and typed
coverage projections. `extraction/registry.py` validates and orders them once.
Primitive CLI shapes remain in `section_registry`. Coverage uses the same
projections, including family filters and parent selectors. Nested projections
never run a second handler. Multiple projections for one path require a
documented reason on its single owner.

The catalogue records the historical execution order. The
[dispatch baseline](../baselines/fortigate_extraction_e4_dispatch.json)
records all 147 invocations and their arguments. The registry tests compare
both the catalogue and the actual extraction calls with that baseline.

SD-WAN health-check SLA projections use an anonymous settings parent. The
previous selector named a field absent from that settings model and produced no
parent identity. The catalogue now records that selector as absent.

## E6 domain handlers

Domain handlers reuse the shared numeric identity and ordered child extraction
primitives where their source contracts match. Grouped edits and individual
child occurrences retain their existing ordering. Handlers retain specialised
mapping for family shape, parent context, nested settings and ordered actions.
Secret presence can retain absent, set and unset states without storing values.
The per-path and public E1 fingerprints remain the parity checks.

## E7 scaling

The index retains extraction order and evidence order using temporary child
links. It no longer copies entire subtrees at each level. Native-backup
verification builds a scoped lookup for the sections it checks. Duplicate
sections remain ambiguous. Coverage reuses collection access and avoids
unnecessary model attribute lookups. Evaluation keys retain their node owners
for the duration of the run.

The [scaling measurements](../baselines/fortigate_extraction_e7_metrics.json)
include five warm samples, the first execution, peak process memory and
separate instrumented counts. They also record the depth and VDOM lookup
comparisons. Run `python -m scripts.benchmarks.benchmark_fortigate_scaling
--output <file>` for the scaling cases. The extraction benchmark also accepts
`--index-depth` and `--metadata-scopes` for the focused measurements.

The measurements cover host native and Python fallback execution. Browser
runtime verification is separate. Deep paths and evidence volume still affect
cost. The measurements do not establish strict linearity for every input.

## E8 execution

The extractor executes the validated `BINDINGS` tuple in order. Each binding
owns its invocations and projections. The extractor builds one index and one
evaluation context, then captures independent source evidence and metadata.
The tree is released in the outer `finally` block on success or failure.
No handler is skipped based on an inferred absence of source paths.

## Adding a supported section

1. Add the native CLI field shape to `section_registry/`. Keep unknown syntax
   and unsupported values in source evidence.
2. Add the source model and its collection to the owning `model/<domain>/`
   modules. Preserve source scope and native keys.
3. Implement the handler in `extraction/<domain>/`. Reuse the shared primitives
   only when their ordering and identity rules match.
4. Register the handler and its typed projections in
   `extraction/bindings/<domain>.py`. Specify execution and inventory order,
   parent selectors and family filters. Document intentional multiple
   projections on the owning binding.
5. Add focused source, coverage and redaction tests. Run the registry tests,
   extraction inventory audit and relevant native and portable checks.

A primitive schema alone does not establish typed support. Declare deliberately
untyped schemas in `SOURCE_ONLY_PATHS`. Unknown sections remain in the
independent source inventory.

## E10 acceptance

The model baseline is `4aadd4317eb50cb2fed007aefd7552c813fce7b4`. The extraction
implementation is `759cda45680c2ad47b97ebb6e954d8a8c6257b8b`. The acceptance
commit adds a deterministic metadata lookup test
and this report. The E1 fingerprints cover 379 native paths and the synthetic
public report, workbook, validation and conversion contracts. Both host-native
and Python fallback fingerprints matched.

The full Python suite passed with 3,058 tests and 21 subtests. The FortiGate
suite passed with 549 tests and 21 subtests before the final metadata test was
added. Conversion passed with 279 tests. Ruff, compilation, repository,
documentation, architecture and extraction inventory checks passed. The
frontend passed 411 tests, lint and build.

Host native builds and verification passed. The isolated desktop production
installer built successfully. Packaged Windows acceptance passed all 23
required outcomes, including signed updates, rejection, recovery, rollback
and WebView cleanup. The WASM split wheels verified and the static artifact
built. Chromium passed the local Cloudflare smoke and privacy checks at
12,000 addresses. The worker and browser Python tests passed.

The [E7 measurements](../baselines/fortigate_extraction_e7_metrics.json)
retain samples, peak RSS and instrumented counts. The scoped native-backup
lookup took 19 ms at 2,000 VDOMs versus 691 ms before the change. The
[E10 topology comparison](../baselines/fortigate_extraction_e10_topology.json)
uses the model baseline because the workflow's `c5009a0` revision was absent
from this checkout. With 0, 1 and 10 switches, median extraction changes were
−8.9%, +0.6% and −4.0%. End-to-end changes were −12.5%, +0.5% and −4.0%.
Each case used three measured runs with native extensions enabled. These
synthetic measurements do not establish a universal speedup.

The acceptance follows the local equivalents of
[Regression](../../.github/workflows/regression.yml),
[Static Web](../../.github/workflows/build-static-web.yml),
[Cloudflare](../../.github/workflows/cloudflare.yml) and
[CI](../../.github/workflows/ci.yml). Cloudflare deployment was not run.
Physical iOS Safari and live-device configurations were not tested.

The intentional changes include sanitized DLP and automation value maps and
the corrected anonymous SD-WAN SLA parent selector. Unknown syntax remains
source evidence. The retained public `FGConfig` alias is limited to the
model package boundary.
