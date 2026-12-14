# Backend Architecture

## Layered Package Boundaries

- `web.py` and `web_api/`: HTTP Flask routes, request parsing, access control, error translation, and response serialization.
- `main.py`: CLI entry point delegating workflows to `application/`.
- `application/`: Workflow orchestration (`dependencies.py`, `source/`, `migration/`, `tsf/`, `simulators.py`, `portable_cli.py`, `sanitization.py`, `live_collection.py`). Application services must not import `web_support/` or Flask request globals.
- `vendors/`: Vendor-native parsers, extractors, models (`model/`), transforms (`transform/` / `transforms/`), derived views (`derived`), maintenance evaluators (`maintenance.py`), policy lookup evaluators (`policy_lookup.py`), and source Excel/web reporting (`export/`, `web_report`).
- `analysis/`: Vendor-neutral analytical contracts and dispatch (`traffic/`, `configuration/`, `objects/`, `security/`, `maintenance/`).
- `conversion/`: Pair-specific directional planners, design/approval facades, validation, and renderers across 14 directional migration pairs.
- `source_reporting/`: Presentation, Excel lifecycle/fast xlsx serialization, source report contracts/registry, and PM workbook export.
- `collection/`: Device acquisition collectors (Check Point, Cisco ASA, Cisco FTD, Juniper SRX).
- `sanitization/`: Secret redaction and configuration anonymization.
- `infrastructure/`: Session authorization store (`cache/session_store.py`) and shared immutable analysis cache (`cache/analysis_cache.py`).
