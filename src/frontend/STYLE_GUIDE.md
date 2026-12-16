# Frontend Styling Guide

This guide defines the styling conventions for `src/frontend/` so human contributors and AI coding tools keep styles consistent, theme-safe, and easy to maintain.

## 1. Design Tokens (Source of Truth)

All CSS custom properties live in:
- `src/styles/tokens.css` (palette, light theme defaults, spacing, radii, typography—Windows UI fonts prioritize `'Segoe UI Variable', 'Segoe UI'`)
- `src/styles/themes.css` (`[data-theme='dark']` and `[data-theme='light']` overrides, including `color-scheme`)

**Hard rule:** Never invent unverified `--*` variable names (such as `--text-body`, `--accent`, or `--status-warn-bg`). This is enforced by `tests/designSystem.test.mjs`.

Core tokens to use:
- **Surfaces:** `--canvas`, `--surface`, `--surface-muted`, `--surface-hover`, `--bg-input`, `--sidebar`, `--sidebar-hover`, `--sidebar-active`
- **Text:** `--text-heading`, `--text-main`, `--text-muted`, `--color-on-primary`
- **Borders:** `--line`, `--line-divider`, `--line-strong`
- **Brand & Interactive:** `--color-primary`, `--color-primary-hover`, `--color-primary-subtle`, `--color-accent`, `--focus-ring`
- **Status & Semantic Badges/Rows:** `--warning`, `--danger`, `--success`, `--fw-allow`, `--fw-allow-soft`, `--fw-warn`, `--fw-warn-soft`, `--fw-deny`, `--fw-deny-soft`, `--fw-info`, `--fw-info-soft`, `--fw-purple`, `--fw-purple-soft`, `--fw-row-*-bg`, `--fw-row-*-text`
- **Spacing, Radii & Typography:** `--space-1`..`--space-8`, `--control-height`, `--control-height-compact`, `--radius-sm`, `--radius-md`, `--radius-lg`, `--font-ui`, `--font-display`, `--font-mono`, `--font-size-small`, `--font-size-body`, `--font-size-title`
- **Shadows:** `--shadow-panel`, `--shadow-popover`

## 2. Reuse Shared Primitives First

Before adding custom CSS classes, check and reuse:
- Components in `src/components/common/`: `Button`, `ErrorBanner`, `LoadingState`, `Badge`, `AlertBox`, `CollapsibleSection`, `KeyValueGrid`, `DataTable`, `Toast`
- Global utility classes in `src/styles/primitives.css`: `.panel`, `.field`, `.action-row`, `.primary-button`, `.secondary-button`, `.outline-button`, `.text-button`, `.button-compact`, `.ui-alert*`, `.ui-collapsible*`, `.ui-kv-*`, `.fw-badge*`, `.fw-legend*`, `.fw-card*`, `.fw-kv-row*`, `.fw-expander*`, `.fw-mono`, `.loading-state`, `.error-banner`, `.visually-hidden`

## 3. Stylesheet Architecture (Keep `App.css` Retired)

- **`src/App.css` is retired to `@import './styles/primitives.css';`.** Never add rules to `src/App.css` (`tests/designSystem.test.mjs` enforces a `<= 50`-line ratchet).
- **App-wide base & shell styles**:
  - `src/index.css`: document reset, thin scrollbars, `overscroll-behavior: none`, and `html[data-desktop='true']` native selection/cursor rules.
  - `src/components/layout/AppShell.css`: shared shell, sidebar, workspace header bar, and responsive layout.
- **Component & feature stylesheets** (colocated next to their components):
  - Prefer CSS Modules (`*.module.css`) for self-contained components (`DataTable.module.css`, `Toast.module.css`, `Sidebar.module.css`, `UnifiedMigrationWorkflow.module.css`).
  - Or place styles in a feature-scoped CSS file imported by the component or `src/main.tsx` (such as `SourceConfiguration.css`, `SourceReport.css`, `Overview.css`, `ReportTabs.css`, `ReportDetails.css`, `WhereUsedPanel.css`, `QuickSearchModal.css`, `VpnInspectorView.css`, `SecurityAuditPanel.css`, `PmLookupPanel.css`, `SingletonPropertyGrid.css`, `SdwanView.css`, `SslToIpsecPanel.css`, `simulatorsAndDiff.css`, `ConfigurationSanitizerPanel.css`, `ConfigChatWidget.css`, `TsfExplorer.css`).

## 4. Desktop Behavior, Visual Effects & Verification

- **Desktop native selection**: `initDesktopRuntime()` (`src/utils/desktop.ts`) sets `data-desktop="true"` on `<html>` inside the `pywebview` desktop shell, disabling selection on chrome while keeping `user-select: text` on `input`, `textarea`, `code`, `pre`, `td`, `.fw-mono`, `.fw-chat-panel`, and alerts. Do not put `user-select: none` on inspectable/copyable data cells.
- **Restrained effects**: prefer semantic tokens, clean borders, and subtle state transitions over heavy shadows, gradients, or animations. Respect `@media (prefers-reduced-motion: reduce)`.
- Avoid inline `style={{ ... }}` except for truly dynamic values (e.g. calculated widths/positions).
- Verify all frontend changes before finishing (use `npm.cmd` in Windows PowerShell if `npm.ps1` is blocked):

```bash
cd src/frontend
npm test
npm run lint
npm run build
```

## 5. Compact Enterprise Workspace (target specification)

One shared shell; two base layouts: Explorer and Flat Content. Use PatternFly for enterprise navigation/toolbars/drawers, Material Design 3 for semantic colours, typography and states, Carbon for dense structured data, and Google Modern Web Guidance for native HTML/CSS and responsive implementation. WCAG 2.2 AA remains an acceptance constraint. No additional UI library.

- Borderless 44px workspace header, 248/52px sidebar, 34px navigation items, 12px page gutter, 4/8/12/16px spacing. Keep shell vertical divider.
- Scrollable subsection 34px and optional category 28px, no wrapping; keep selected items visible and preserve semantic tabs versus filter buttons.
- Toolbar: Search, Filters (scope and search field), Columns, CSV where applicable. 30px controls, 36px nominal toolbar. Preserve existing feature actions, state and export semantics.
- Shared tables: minimum 30px rows; ordinary text limited to two lines (~42px), 13px body, 12px header and mono, sticky minimum 32px header, 3px 8px cells. Target fixed wrap without user toggle; validate virtual measurement before rollout. Preserve full-value access.
- Flat content: vertical sections, 14px/600 headings, 16px section gaps, no default card borders/shadows. Adaptive property (180px min) and form grids (220px min); metrics 22px. Keep specialist split views for actual comparison or linked selection.
- All dimensions nominal desktop CSS pixels; permit zoom/reflow and accessible target sizes. Keep browser/WebView2 parity.

References: [PatternFly](https://www.patternfly.org/), [Material 3](https://m3.material.io/), [Carbon](https://carbondesignsystem.com/), [Modern Web Guidance](https://developer.chrome.com/docs/modern-web-guidance/), [WCAG 2.2](https://www.w3.org/TR/WCAG22/).

Implementation status: staged rollout; specifications above are targets, not a claim that all existing feature views have migrated. Compare against baseline, run npm test/lint/build, then verify actual browser and WebView2, keyboard/zoom, themes and large tables before merging.

### Refinement rollout

Ordinary report inventory uses remaining desktop workspace height and a shared 24px nominal result footer. Short or narrow windows retain natural document flow. Embedded diagnostic tables retain their own natural/capped height. Certificate status categories and address types use filter buttons; actual independent views remain tabs. Analysis-specific evidence cells and exports retain their existing semantics. Fixed-height virtual tables use direct index arithmetic; dynamic tables retain measured offsets. These changes require browser/WebView2 validation before release, including resize, zoom, overflow, scroll stability, and comparison at 1k/10k/50k rows.
