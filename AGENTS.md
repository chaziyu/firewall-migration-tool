# AGENTS.md

Follow the [documentation index](docs/README.md). Runtime versions and dependencies are defined by the repository configuration files, not this document.

## Architecture & Semantic Rules

- **Pipeline**: `Vendor Source → Parser / Adapter → VendorConfig → Relationships / Transforms → DerivedViews → Validation → Preview / Excel`
- **Hard boundaries**:
  - `VendorConfig` is immutable after extraction—never mutate it, fill defaults, repair references, infer objects, or delete unsupported data (`raw_extra`).
  - Keep semantics out of parsers, validation, web routes, Excel, and React (frontend is strictly presentation-only).
  - Never expose or persist secrets (safe presence metadata like `Password Configured = Yes` is allowed).
  - Do not modify implemented migration pairs without prior review.

| Layer | Responsibility |
|---|---|
| `Tokenizer / Parser / Adapter` | Syntax & source structure only |
| `Command Evaluator / Transforms` | Command & vendor semantics, genuine derivation |
| `VendorConfig` | Authoritative explicit source state (immutable) |
| `Relationships / DerivedViews` | References, topology, read-only derived state |
| `Validation` | Detect and report only |
| `Preview / Excel / React` | Presentation only |
| `Collection / Conversion` | Acquisition / pair-specific planning & rendering only |

## Vendor & Frontend Rules

- **Semantic authority**: `docs/references/vendor/`.
- **Source inputs**: FortiGate = `.conf`/`.cfg` only; PAN-OS = XML only (TSF Explorer = `.tgz`/`.zip`).
- **Frontend styling**: Follow `src/frontend/STYLE_GUIDE.md` (design tokens only; no new styles in `App.css`).
- **Modern Web Guidance**: For HTML, CSS, and client-side behavior in `src/frontend/`, follow [the project skill](.agents/skills/modern-web-guidance/SKILL.md) from [GoogleChrome/modern-web-guidance](https://github.com/GoogleChrome/modern-web-guidance). Search and retrieve relevant guides before implementation. Use generic queries without project or customer data and pass `--telemetry=false`. Check browser and desktop WebView2 compatibility, including fallbacks, while preserving the styling and presentation-only rules above.

## Backend Consolidation

- Follow [backend architecture](docs/architecture/backend.md) for structure, naming, import boundaries and review thresholds.
- Use the [backend refactor baseline](docs/baselines/backend_refactor.md) and `python -m scripts.audits.audit_backend_structure` before structural changes.
- Split by responsibility, not length. Preserve vendor semantics, lazy imports, cache ownership and output contracts.
- Record actual correctness and performance evidence before behavior-sensitive refactoring.

## Verification

- Prefer DI hooks (e.g., SOURCE_COLLECTOR_REGISTRY on Flask app.config) over monkeypatching.
- Follow the [testing guide](docs/development/testing.md); report only checks that actually ran.
- For documentation changes, run `python -m scripts.audits.audit_documentation`.

## Desktop Release Constraints

- Follow [desktop release procedure](docs/deployment/desktop_release.md) when explicitly asked to bump and push main or publish a desktop release.
- Verify a unique version tag and clean local HEAD matching origin/main. Never bypass signed manifest, native acceptance or configured release gates.
- Keep signing keys, certificates and passwords outside the repository and build caches. Stop publication if the required signing key is missing.
