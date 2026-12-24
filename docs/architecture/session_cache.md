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

## Current runtime behavior

- The analysis cache uses bounded LRU/TTL storage, single-flight loading and bounded concurrent loads. Core analysis and derived entries share an estimated retained-byte budget. Derived admission may reclaim older derived entries but must never evict a core analysis; core admission reclaims derived entries before older cores when necessary.
- Local/desktop default analysis budget: 350 MiB and four entries. Public defaults: 512 MiB and 16 entries before deployment overrides. LAN lab mode uses its own defaults (256 MiB and four entries). Default TTL is 1800 seconds, subject to configuration. See infrastructure/cache/settings.py and web_support/lan_server.py for authoritative settings.
- Sealed source storage has a separate budget (local/desktop default 64 MiB, public default 128 MiB). It holds compressed, authenticated-encrypted source bytes. It is not the same as analysis cache occupancy.
- Memory estimation has byte and traversal limits. Estimated retained bytes are not a process RSS limit. Track cache admission, derived/core evictions, single-flight waits and estimation cost separately.
- Deferred preview sections use the per-vendor support contract and direct detail paths where implemented. Preserve initial counts and full/deferred row parity. Do not rebuild unrelated sections to serve a deferred request.
- Reuse the existing cache lifecycle and A/B benchmarks listed in [testing](../development/testing.md); never treat historical estimates as measured runtime results.
