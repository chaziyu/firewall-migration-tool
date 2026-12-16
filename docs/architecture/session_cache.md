# Session Provenance and Analysis Cache

- **Session authorization (`infrastructure/cache/session_store.py`)**: Binds authorized sessions (`session_id`, `vendor`, `source_digest`) with expiration (`is_authorized()`) and explicit revocation (`revoke()`).
- **Shared immutable analysis cache (`infrastructure/cache/analysis_cache.py`)**: Keys immutable parsed analysis results by `(vendor, source_digest, analysis_options)` so semantically identical configurations can share read-only `VendorConfig` and `DerivedViews` safely without cross-session state mutation.
- **Session provenance isolation (`application/source/session.py`)**: Keys source collection provenance by `(session_id, vendor, source_digest, evidence_id)` (`compute_evidence_identity`), preventing identical configuration text across different sessions or different collection attempts (`complete` vs `partial`, distinct filenames/evidence) from inheriting another session's collection provenance.
- **Concurrent reset & TTL coordination**: `reset_session()` increments generation counters and coordinates cache revocation with session expiration; `application/migration/design.py` fails closed when required collection completeness metadata is absent.

## Cache ownership and deferred previews

- Analysis and sealed source storage have separate process-local budgets. Runtime defaults and environment overrides are defined in `infrastructure/cache/settings.py`; deployment overrides are in `.env.example` and the deployment configuration.
- `application/source/preview.py` owns normalized preview and deferred section dispatch. Reuse the cached analysis and derived keys; do not rebuild extraction solely to return one section.
- Frontend cache is a presentation/transport optimization, not an authority for session authorization or immutable source state. Inspect current frontend storage and request scheduling implementation before changing prefetch policy.
- Keep eviction, session expiration, concurrent reset and cache/index ownership coordinated. Do not assume proposed cache budgets or prefetch rules are already implemented.
