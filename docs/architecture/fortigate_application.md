# FortiGate Application Layer Architecture

## Baseline & Scope

- Branch: `refactor/fortigate-application`
- Base commit: `f568f25a9f01754be874a99fe0e4adeae16a6573` (Reporting P10 acceptance)
- Platform acceptance (EXE, Static Web/WASM, deployment) is maintainer-owned and outside this source-level refactoring.

## Workflow & Ownership

```text
HTTP / CLI adapter
  -> SourceInput + ApplicationDependencies
  -> SourceIntakeService
       detection (application/source/detection.py)
       decode / digest / size validation
       SourceSessionCoordinator (authorization + provenance)
       AnalysisCache / SealedSourceStore
       SourceReporter.analyze_source() on cache miss (single helper)
  -> AnalysisResult (opaque vendor-native analysis + scoped evidence envelope)
  -> application use cases reusing the same analysis
       SourcePreviewService   -> canonical reporting projections
       SourceAnalysisService  -> object evidence / search / diagnostics
       SourceExportService    -> existing workbook writer
       ConversionEngine       -> existing target-specific planning/rendering
```

## Module Responsibilities

| Module | Responsibility |
|---|---|
| `application/source/detection.py` | Pure vendor auto-detection rules and `VendorAutoDetectError` |
| `application/source/intake.py` | Decode, digest, input validation, and `SourceIntakeService` orchestration |
| `application/source/session.py` | Sole authorization, provenance, generation, and cache coordination owner |
| `application/source/preview.py` | Preview, deferred sections, identity/relationship queries, and bounded paging |
| `application/source/analysis.py` | Object analysis workspace, lifecycle evaluation, and where-used dispatch |
| `application/source/object_evidence.py` | Thin vendor dispatch for object rows and usage edges |
| `application/source/export.py` | Transport-independent Excel workbook export and artifact naming |
| `vendors/fortigate/source_report.py` | Canonical FortiGate pipeline and lazy `ReportContext` owner |
| `vendors/fortigate/object_evidence.py` | FortiGate address rows and usage edges (delegated from application dispatch) |

## Phase Ledger

| Phase | Focus | Status |
|---|---|---|
| A1 | Architecture audit and baseline | Done |
| A2 | Intake organisation and transport-independent contracts | Done |
| A3 | Canonical source-analysis orchestration | Done |
| A4 | Session, provenance and cache lifecycle | Done |
| A5 | Preview, deferred sections and paging | Done |
| A6 | Object analysis, search and diagnostics integration | Done |
| A7 | Export and conversion handoff | Done |
| A8 | Performance and memory optimisation | Done |
| A9 | Consumer migration and legacy retirement | Done |
| A10 | Final source-level verification and handoff | Done |

## Retained Compatibility Re-exports

- `application/source/intake.py` re-exports `AUTO_DETECT_ERROR_MSG`, `VendorAutoDetectError`, and `detect_source_vendor` from `application/source/detection.py` for existing internal/external callers.
- `application/source/object_evidence.py` re-exports `fortigate_edges` from `vendors/fortigate/object_evidence.py` for existing callers.
- `SourcePreviewService.build_preview()` retains fallback deferred-count dispatch for vendors that do not yet implement `deferred_section_counts()`.
