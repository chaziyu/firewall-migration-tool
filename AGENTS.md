# AGENTS.md

## Project Context

- Firewall configuration analysis, reporting, live collection, diagnostics and directional offline migration.
- React/Vite frontend, Flask backend, CLI, native Win32/WebView2 desktop launcher, and C++ native extensions with Python fallbacks.
- Use the configured runtime versions and dependencies; do not duplicate or invent version requirements.
- The experimental [browser runtime](browser-runtime/README.md) is a feature-branch packaging target. Keep browser-specific transport, limits and asset caching isolated; preserve native deployment defaults and the shared planner/approval contracts.
- Start with the [documentation index](docs/README.md) and relevant domain guide.

## Architecture Rules

- Pipeline: Vendor Source → Parser / Adapter → VendorConfig → Relationships / Transforms → DerivedViews → Validation → Preview / Excel.
- VendorConfig is immutable after extraction. Never mutate it, fill defaults, repair references, infer objects into source state, or discard unsupported data (raw_extra).
- Parsers/adapters handle syntax and explicit source structure only. Command evaluators/transforms own vendor semantics and genuine derivations.
- Relationships and derived views are read-only. Validation detects and reports; it does not repair source state.
- Web routes handle transport; application services orchestrate workflows. Excel, preview presentation and React must not introduce vendor semantics.
- Collection acquires source evidence; conversion performs pair-specific planning and rendering. Keep reporting independent of conversion.
- Do not modify implemented migration pairs without prior review. Preserve directional isolation and fail closed for unsupported or ambiguous conversions.

## Vendor Semantic Rules

- Use [vendor and semantic references](docs/references/README.md) and official version-specific vendor documentation as semantic authority.
- Do not invent defaults, target syntax, feature support or migration equivalence. Explicitly mark unsupported or unverified behavior.
- Preserve source scope, ordering, provenance, duplicates, unresolved references and unknown syntax.
- FortiGate accepts .conf/.cfg; PAN-OS accepts XML; PAN-OS TSF accepts .tgz/.zip. Do not silently broaden input contracts.

## Backend Standards

- Follow [backend architecture](docs/architecture/backend.md) for naming, layout, import direction, packaging and complexity review thresholds.
- Preserve the existing modular monolith. Prefer existing cohesive modules and proven shared utilities; avoid unnecessary layers, generic abstractions and redundant wrappers.
- Split by responsibility rather than LOC alone. Avoid circular dependencies and new cross-layer violations.
- Load native extensions through the centralized native runtime loader. Preserve Python fallback and native parity.

## Frontend Standards

- Follow [frontend architecture](docs/architecture/frontend.md) and [STYLE_GUIDE.md](src/frontend/STYLE_GUIDE.md). Use existing design tokens and shared components; do not add styles to App.css.
- For HTML, CSS and client-side behavior, follow the [Modern Web Guidance skill](.agents/skills/modern-web-guidance/SKILL.md) from [GoogleChrome/modern-web-guidance](https://github.com/GoogleChrome/modern-web-guidance).
- Retrieve relevant guidance before implementation; use generic queries without project/customer data and pass --telemetry=false.
- Preserve browser and desktop WebView2 compatibility, fallbacks, accessibility and presentation-only boundaries. Follow the shared layout, fixed table geometry and motion policies in STYLE_GUIDE.md; do not add table scroll animation or geometry measurement.

## Performance Rules

- Follow [session and cache architecture](docs/architecture/session_cache.md).
- Reuse cached immutable analysis, derived data and reference indexes. Do not repeat extraction or full preview construction just to serve one deferred section.
- Preserve lazy imports, deferred section fast paths, bounded cache ownership, eviction and session invalidation. Derived admission must not evict core analyses; reclaim derived data first under pressure. Avoid unnecessary copying and eager computation.
- Before behavior-sensitive structural changes, run the [backend baseline checks](docs/baselines/backend_refactor.md) and compare representative cold/warm analysis, preview, export, memory and startup measurements under equivalent conditions.

## Security Rules

- Never expose or persist passwords, hashes, tokens, private keys, PSKs or equivalent secrets. Safe presence metadata (e.g. Password Configured = Yes) is allowed.
- Preserve sanitization, session authorization and provenance isolation, access controls, artifact integrity and fail-closed behavior.
- Live collection is restricted to authorized local/desktop access. Do not bypass public-mode restrictions, trust checks or release signing.
- Local Mode Web.bat binds loopback; LAN Hosting CTC Test.bat enables session-only, capability-protected CTC AI automatically; the workspace is unauthenticated, private-IPv4, OS-assigned-port lab hosting for isolated synthetic data only. Never use it for customer data or internet exposure. Preserve public-mode restrictions, explicit host allowlisting and disabled proxy trust; do not weaken normal public authentication. See the [deployment guide](docs/deployment/README.md).
- Keep customer configurations, credentials and signing material out of repository files, logs and generated audit evidence.
- For the experimental browser build, keep API processing local, allowlist only immutable static assets for caching, and retain blocked Gemini, live-device, exposure-probe, TSF and native updater capabilities. The explicit CTC browser test may use only a validated imported private endpoint, dedicated inference token in memory, bounded local summaries, and browser permission/CORS; no automatic requests, arbitrary proxy, redirects, persistent credentials or admin gateway tokens. Do not treat private addressing alone as authorization. Do not persist customer payloads for recovery or weaken approval/integrity checks. CSV is not anonymization.

## Refactoring Rules

- Inspect existing code, tests and relevant documentation before editing; keep changes scoped to the requested objective.
- Keep structural refactors separate from functional or vendor-semantic changes where practical.
- Preserve API contracts, source identities, output ordering, exported formats, and documented security boundaries.
- Remove obsolete code only after verifying consumers and equivalent regression coverage. Do not add compatibility shims without a demonstrated need.
- Update affected documentation and tests in the same change. Use the [documentation conventions](docs/README.md) rather than duplicating authoritative settings.

## Verification

- Follow the [testing guide](docs/development/testing.md). Prefer DI hooks (e.g. SOURCE_COLLECTOR_REGISTRY on Flask app.config) over monkeypatching.
- Backend: run relevant pytest suites, compileall and Ruff; include architecture checks for structural changes and native/fallback/parity checks when affected.
- Frontend: run npm test, npm run lint and npm run build for frontend changes.
- Documentation: run python -m scripts.audits.audit_documentation; for backend structure changes run python -m scripts.audits.audit_backend_structure.
- Browser runtime: preserve the feature-branch Pages verification gate and use synthetic configurations; inspect build and deployment results separately. Linux WebKit is not physical iOS validation. Do not raise memory guards or remove verification to obtain a deployment pass.
- Report only checks actually executed, their results, and remaining verification. Do not claim unmeasured performance gains or suppress failures to obtain a pass.

## Release Rules

- Publish a desktop release or bump/push main only when explicitly requested. Follow the [desktop release procedure](docs/deployment/desktop_release.md).
- Verify a unique version tag and clean local HEAD matching origin/main.
- Keep signing keys, certificates and passwords outside the repository and build caches; stop publication when the required signing key is missing.
- Never bypass signed manifests, native acceptance or configured release gates.

- Use `Run Local CI.bat --scope full` for local source regression verification; use targeted scopes for smaller changes. Inspect the generated report and do not claim unexecuted checks passed.
