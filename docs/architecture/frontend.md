# Frontend Architecture

The React/Vite frontend under `src/frontend/` is strictly presentation-only.

- `src/platform/`: Platform transport and desktop WebView2 bridge (`desktop/`). `utils/desktop.ts` is retained only as a compatibility facade for external imports.
- `src/features/report/`: Source report presentation, formatting, tables, validation links, and CSV exports (`presentation/`).
- `src/features/tsf/`: Palo Alto TSF Explorer UI.
- `src/features/sanitizer/`: Configuration anonymizer UI.
- `src/features/migration/`:
  - `adapters/`: Shared contracts (`contracts.ts`), field grouping and presentation normalization (`normalization.ts`), ASA review normalization (`vendorSuggestions.ts`), and pair adapter dispatch (`registry.ts`).
  - Per-pair directional modules (`<source>To<Target>/adapter.ts`, `migrationApi.ts`, `reviewSelection.ts`) delegating prepare/approve/build/download flows to backend endpoints.
  - Design tokens only in stylesheets (see `src/frontend/STYLE_GUIDE.md`); `App.css` line count is bounded by tests.
