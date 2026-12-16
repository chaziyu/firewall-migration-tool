# AGENTS.md

## Runtime & Packaging

- **Stack**: React/Vite (`src/frontend/` → `dist/`) + Flask (`src/fwmigrate/web.py`) + CLI (`src/fwmigrate/main.py`). Python 3.14 (`.python-version`), Node 24 (`.node-version`).
- **Hosting & access**: Single-worker Gunicorn (`WEB_MODE=public` default); live collection requires `WEB_MODE=local` + loopback (`403` in `public`).
- **Local & Desktop**: `Start Local.bat` bootstraps `uv` + Python 3.14 (`.python/`, `.venv/`), builds `src/frontend/dist/` if missing, and runs Flask on `127.0.0.1:5000`. Desktop builds use `Build Desktop App.bat [fast|production|release]` for the hybrid Nuitka hotspot + PyInstaller backend and Inno Setup 6 installer (`lzma2/fast`).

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

- Follow `docs/architecture/backend.md` for structure, naming and review thresholds.
- Use `docs/architecture/backend_refactor_baseline.md` and `python -m scripts.audits.audit_backend_structure` before structural changes.
- Split by responsibility, not length. Preserve vendor semantics, lazy imports, cache ownership and output contracts.
- Record actual test and benchmark evidence before behavior-sensitive refactoring.

## Verification

- Prefer DI hooks (e.g., `SOURCE_COLLECTOR_REGISTRY` on Flask `app.config`) over monkeypatching. Only report checks that actually ran:
  - Python: `python -m compileall -q src tests scripts`, `ruff check src tests scripts`, `python -m pytest -q`
  - Frontend (`src/frontend/`): `npm test`, `npm run lint`, `npm run build`

## Desktop Release Workflow

- When the user asks to **bump version and push to `main`** (or publish a desktop release):
  1. Bump `project.version` in `pyproject.toml` (patch increment unless a specific version is requested) and confirm `v<version>` does not already exist locally or on `origin`.
  2. Commit the changes and `git push origin main` so the working tree is clean and local `HEAD` matches `origin/main`.
  3. Run `"Publish Desktop Release.bat"` to execute the cached `production` build, `scripts/acceptance/desktop_smoke.py`, installer/manifest signing (`SHA256SUMS.txt` + `SHA256SUMS.txt.sig`), and GitHub Release publication (`FirewallMigrationTool-Setup-<version>.exe`, `SHA256SUMS.txt`, `SHA256SUMS.txt.sig`).
  4. Keep signing keys/certificates outside the repository and build caches (`UPDATE_MANIFEST_PRIVATE_KEY_PATH` or `UPDATE_MANIFEST_PRIVATE_KEY_PEM`, and optional `FWMIGRATE_SIGNING_CERT_PATH`). If the updater manifest private key is not configured locally, stop and report it rather than bypassing manifest signing (the manual `.github/workflows/release-desktop.yml` workflow remains available as a cloud fallback).
