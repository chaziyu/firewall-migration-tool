# Frontend Styling Guide

This guide defines the styling conventions for `src/frontend/` so human contributors and AI coding tools keep styles consistent, theme-safe, and easy to maintain.

## 1. Design Tokens (Source of Truth)

All CSS custom properties live in:
- `src/styles/tokens.css` (palette, light theme defaults, spacing, radii, typography—Windows UI fonts prioritize `'Segoe UI Variable', 'Segoe UI'`)
- `src/styles/themes.css` (`[data-theme='dark']` and `[data-theme='light']` overrides, including `color-scheme`)

**Hard rule:** Never invent unverified `--*` variable names (such as `--text-body`, `--accent`, or `--status-warn-bg`). This is enforced by `tests/components/designSystem.test.mjs`.

Core tokens to use:
- **Surfaces:** `--canvas`, `--surface`, `--surface-muted`, `--surface-hover`, `--bg-input`, `--sidebar`, `--sidebar-hover`, `--sidebar-active`
- **Text:** `--text-heading`, `--text-main`, `--text-muted`, `--color-on-primary`
- **Borders:** `--line`, `--line-divider`, `--line-strong`
- **Brand & Interactive:** `--color-primary`, `--color-primary-hover`, `--color-primary-subtle`, `--color-accent`, `--focus-ring`
- **Status & Semantic Badges/Rows:** `--warning`, `--danger`, `--success`, `--fw-allow`, `--fw-allow-soft`, `--fw-warn`, `--fw-warn-soft`, `--fw-deny`, `--fw-deny-soft`, `--fw-info`, `--fw-info-soft`, `--fw-purple`, `--fw-purple-soft`, `--fw-row-*-bg`, `--fw-row-*-text`
- **Spacing, Radii & Typography:** `--space-1`..`--space-8`, `--control-height`, `--control-height-compact`, `--radius-sm`, `--radius-md`, `--radius-lg`, `--font-ui`, `--font-display`, `--font-mono`, `--font-size-small`, `--font-size-body`, `--font-size-title`
- **Shadows:** `--shadow-panel`, `--shadow-popover`

## 2. Reuse Shared Primitives & Components First

Before adding custom CSS classes, check and reuse:
- **Layout & Navigation (`src/components/templates/`)**: `ExplorerTemplate`, `ToolRunnerTemplate`, `StepWorkflowTemplate`, `TabBar`, `FilterToolbar`, `ToolbarDisclosure`, `MetricGrid`
- **Content & Primitives (`src/components/common/`)**: `SectionHeader`, `ContentSection`, `PropertyTable`, `KeyValueGrid`, `FormGrid`, `StructuredList`, `DataTable`, `AlertBox`, `CollapsibleSection`, `ScrollableStrip`, `Button`, `StatusText`, `Badge`, `ErrorBanner`, `LoadingState`, `Toast`, `useInspectorDialog`
- Global utility classes in `src/styles/primitives.css`: `.panel`, `.field`, `.action-row`, `.primary-button`, `.secondary-button`, `.outline-button`, `.text-button`, `.button-compact`, `.ui-section*`, `.ui-form-grid*`, `.ui-structured-*`, `.ui-alert*`, `.ui-collapsible*`, `.ui-kv-*`, `.inventory-tone-*`, `.fw-badge*`, `.fw-legend*`, `.fw-kv-row*`, `.fw-expander*`, `.fw-mono`, `.loading-state`, `.error-banner`, `.visually-hidden`

## 3. CSS Ownership & Stylesheet Architecture (Keep `App.css` Retired)

Ownership hierarchy: `tokens.css` → `themes.css` → `primitives.css` → Component CSS Modules → Feature CSS exceptions.

- **`src/App.tsx` imports `styles/primitives.css` directly.** Do not recreate the retired `App.css`; `tests/components/designSystem.test.mjs` enforces this boundary.
- **App-wide base & shell styles**:
  - `src/index.css`: document reset, thin scrollbars, `overscroll-behavior: none`, and `html[data-desktop='true']` native selection/cursor rules.
  - `src/components/layout/AppShell.css`: shared shell, sidebar, workspace header bar, and responsive layout.
- **Component CSS Modules (`*.module.css`)**: self-contained shared components (`TabBar`, `ScrollableStrip`, `FilterToolbar`, `ToolbarDisclosure`, `DataTable`, `MetricGrid`, `ExplorerTemplate`, `ToolRunnerTemplate`, `StepWorkflowTemplate`, `InspectorDrawer`, `Toast`, `Sidebar`).
- **Feature CSS**: genuine domain-specific exceptions only (`SourceConfiguration.css`, `SourceReport.css`, `Overview.css`, `ReportDetails.css`, `WhereUsedPanel.css`, `QuickSearchModal.css`, `VpnInspectorView.css`, `SecurityAuditPanel.css`, `PmLookupPanel.css`, `SingletonPropertyGrid.css`, `SdwanView.css`, `SslToIpsecPanel.css`, `simulatorsAndDiff.css`, `ConfigurationSanitizerPanel.css`, `ConfigChatWidget.css`, `TsfExplorer.css`). Do not duplicate shared table, tab, or toolbar styles in feature CSS.

## 4. Two Base Layouts & Approved Visual Parameters

One shared shell (`AppLayout`, `Sidebar`, `PageHeader`); two base layouts:
1. **Explorer Layout**: configuration inventory and large structured findings (`TabBar` + `FilterToolbar` + `DataTable` filling remaining workspace height + `useInspectorDialog` drawer).
2. **Flat Content Layout**: single vertical flow of flat `ContentSection` blocks for overview, custom analysis, diagnostics (`ToolRunnerTemplate`), and workflows (`StepWorkflowTemplate`).

Approved nominal desktop CSS px targets:
- **Shell**: 248px / 52px sidebar, 30px desktop report nav items (12px labels, 14px icons; mobile drawer retains 34px report rows), comfortable pre-upload Workspace Mode navigation (38px minimum row height, 13px labels, 16px icons, 8px vertical and 12px horizontal padding, 4px row gap, 10px icon gap), 48px borderless workspace header and aligned sidebar brand row, shared 18px display font (page title 700, app wordmark 600), one semantic h1 in PageHeader for both intake modes and loaded report sections; intake descriptions use muted 12px text with no duplicated hero title, mode eyebrow or top spacer, vertically centered 28px minimum file-context box (12px monospace, subtle border, muted surface, 6px radius, 4px 8px padding, 14px file icon, ellipsis with full filename in tooltip), 16px page gutter, 4/8/12/16px spacing.
- **Navigation**: `TabBar` subsection 30px (12.5px font, 10px horizontal padding, 4px gap, 2px underline); category/filter strip 26px (12px font, 6px horizontal padding, 4px gap, outlined tonal selection); native horizontal scrollbar only, with keyboard focus and active-tab reveal via `ScrollableStrip`. Workspace header has 8px bottom spacing, primary tabs add 8px separation before the next level. Explorer navigation and filter stacks own an 8px vertical gap between subsections, secondary controls, legend, toolbar and table; avoid accumulated margins.
- **Toolbar**: 36px nominal height, 30px controls, 12px font, 6px gap, 180–320px flexible search, 240–280px viewport-aware `ToolbarDisclosure` popovers.
- **DataTable**: fixed 35px row height with two-line ordinary text wrap (`data-limited-wrap="true"`, no user wrap toggle), 32px min sticky header, 24px nominal footer, 13px body / 12px header & mono, 1px 8px cell padding and a 16px line height (32px two-line content budget).
- **Content & Grids**: 14px/600 section headings (8px bottom gap, 16px section gap); adaptive 1–4 col `KeyValueGrid` (180px min, 36px min height, 12px/13px label/value); `MetricGrid` (22px/600 value, ~56px strip height); adaptive 1–3 col `FormGrid` (220px min, 30px input height, 12px gap, 4px label gap); `StructuredList` (30px min row).
- **Inspector Drawer**: 400px default width, 320–600px pointer & keyboard resize (rAF-batched), 44px min header, 16px content padding, 12px section gap, modal/full-width on narrow workspaces (`<= 760px`).

## 5. Responsive, Accessibility, Specialist Exceptions & Performance

- **Accessibility & Responsiveness**: Follow **WCAG 2.2 AA** (4.5:1 text contrast, 3:1 UI contrast, >= 24x24 targets, keyboard navigation, visible unobscured focus, native `<dialog>` / `<details>` / `role="tablist"` / `role="group"` semantics, status not colour-only, 200% text resize and reflow). Use CSS Grid, Flexbox, and Container Queries; keep Browser and desktop WebView2 implementations shared.
- **Permitted Specialist Layout Exceptions**: Configuration Diff side-by-side comparison, TSF Explorer file tree & viewer split, topology tree/canvas, Detail Inspector drawer, raw/CLI/log viewers, and meaningful charts.
- **Performance Constraints**: Virtualize large tables (`useVirtualRows`) using constant-time fixed-height offsets and frame-batched visible-range updates; batch inspector resize updates with `requestAnimationFrame`; introduce no additional UI frameworks or runtime dependencies.

## 6. Desktop Behavior & Verification

- **Desktop native selection**: `initDesktopRuntime()` (`src/utils/desktop.ts`) sets `data-desktop="true"` on `<html>` inside the native Win32/WebView2 desktop shell, disabling selection on chrome while keeping `user-select: text` on `input`, `textarea`, `code`, `pre`, `td`, `.fw-mono`, `.fw-chat-panel`, and alerts. Do not put `user-select: none` on inspectable or copyable data cells.
- **External References**: [PatternFly](https://www.patternfly.org/), [Material Design 3](https://m3.material.io/), [IBM Carbon](https://carbondesignsystem.com/), [Google Modern Web Guidance](https://developer.chrome.com/docs/modern-web-guidance/), [WCAG 2.2 AA](https://www.w3.org/TR/WCAG22/).
- Verify all frontend changes before finishing (use `npm.cmd` in Windows PowerShell if `npm.ps1` is blocked):

```bash
cd src/frontend
npm test
npm run lint
npm run build
```

### Native evidence tables and inventory sizing

Native HTML report tables (including PM and Overview exposure) keep compact shared borders, typography and scroll containment in `SourceReport.css`. The `data-shared-table` marker excludes module-owned DataTable elements from these native rules. Evidence may wrap beyond two lines when full prose is needed; do not silently hide guidance. Only inventory sections with more than 50 source rows opt into the desktop workspace-height layout, and the scroll container shrinks to its contents for small filtered results. Keep native small tables content-height. Avoid stacking card margins with section gaps.

### Fixed-height table performance

All shared DataTable consumers use a fixed 35px row height. CSS receives the same value from the React table. The 32px content budget plus 2px padding and 1px bottom border equals 35px; keep virtual geometry invariant. The two-line clamp remains; there is no row measurement, dynamic height map or prefix-offset array. Scrolling updates the rendered range only when its boundaries change. Native PM, Overview exposure and other full-prose evidence tables retain natural row heights and are not forced into fixed-height virtualization. Verify actual row geometry, text resizing, full-value access, and scrolling at 1k/10k/50k records in Browser and WebView2 before release.

### Overview summary layout

Overview uses an adaptive device assessment inside the flat-content layout: hostname and metadata, three compact assessment status tiles, System & Network beside HA and Lifecycle, then full-width exposure evidence and configuration summary. Use a single column below 800px of workspace width, two columns from 800px, and 60/40 from 1200px. Use shared single-pair `PropertyTable` rows (natural height, 34px minimum, 6px 10px padding) for system, HA, lifecycle and configured connectivity, with 16px section and column gaps. Preserve vendor evidence, status semantics, and navigation; no decorative cards or layout measurement. Exposure and posture load independently of full audit; never show zero before assessment completes.

### Bordered property grids

Use `PropertyTable` for Overview system/HA/lifecycle/connectivity properties and singleton configuration groups. Share `--table-outer-border`, `--table-border`, `--surface-muted`, `--surface` and `--radius-sm` with inventory tables. Use 34px minimum rows, 6px 10px padding, 13px/500 labels and values, 45/55 label/value tracks, and one-pixel separators. Use one pair per row in Overview and adaptive two pairs in singleton groups above 700px container width. Wide and incomplete rows span available columns; preserve full values and allow natural height growth without internal vertical scrolling. No sorting, pagination, virtualization, individual cell cards or JavaScript layout measurement. Retain KeyValueGrid for existing specialized diagnostic and VPN inspector layouts until they are visually validated for migration. Configuration-derived connectivity must not imply live reachability.

Configuration summary metrics reuse the same continuous bordered grid and cell spacing as property grids, with up to four adaptive columns. Use compact 18px metric values, warning tones, accessible focus and navigation actions; non-interactive metrics use static cells. No separate metric cards.

### Security Audit layout

Use the standard Explorer layout: borderless workspace header, shared primary subsection tabs (Findings, Certificates, Rule Hygiene), contextual secondary controls, shared search toolbar, and one active result area. Do not render a device hero or separate summary grid. Preserve filter state while switching subsections. Use the shared resizable DataTable for Findings, Certificates, Hygiene Issues and Unused Objects. Give every column an explicit width; preserve fixed 35px virtual rows and full evidence via the record inspector. Use the shared result count footer. Rule Hygiene is directly accessible, not a disclosure; its internal views are issues, unused objects, and draft cleanup CLI. Keep non-redundant hygiene and certificate statistics in their relevant subsections. Place unused-object category filters in the toolbar rather than creating a third navigation row. Use 24px nominal result footers.

### Secondary controls and audit tables

Compact TabBar categories and secondary views use a subtle 1px outline, 6px radius, 26px minimum height, 4px spacing and primary-colored border plus tonal background when selected. Primary subsections retain their underline. Audit tables specify field-based widths (unused objects: 160/280/100/360px), retain keyboard and pointer column resizing, and allow horizontal scrolling. Record identity links and row selection open full-value details through the shared inspector dialog infrastructure. PM Lookup retains its native prose-oriented table with explicit column widths.

### Virtual scroll stability
Virtualized DataTable regions opt out of browser scroll anchoring and vertical overscroll chaining; native short tables keep normal page scrolling. Spacer rows have no text line height, borders or padding. Range calculation clamps the offset to the last complete viewport, preserving constant logical body height and frame-batched updates. Do not add per-row measurements or smooth-scroll animation. Verify rapid wheel scrolling, scrollbar dragging and repeated bottom-edge scrolling in Browser and WebView2.


### Fixed-cell geometry at application zoom
The shared DataTable uses a fixed-size 35px inner cell frame with size containment. Cell padding and bottom separator are included inside the frame, not added to the table row. A table row's CSS height alone is a minimum and can expand when borders or line boxes round at fractional zoom. Keep the frame height synchronized with the virtualizer, preserve the two-line text clamp and inspector access, and give virtual spacer rows stable keys. Verify invariant scroll height at 70–150% application zoom, narrow columns, custom cell renderers, and rapid bottom-edge scrolling. Native evidence tables remain unchanged.


### Shared interaction motion
Use CSS state transitions with the shared 100ms (controls), 160ms (feedback/modal) and 200ms (drawer) tokens. Use opacity and small transforms only for non-table entry effects; keep state updates, focus, disabled state and accessibility announcements immediate. Tabs and steps fade selection indicators; toolbar disclosures fade without overriding collision-position transforms. Mobile navigation, dialogs, inspector drawers, toasts and non-table panels use short entrance effects. Use native dialog top-layer transitions and retain existing close fallback. Do not add global view-transition snapshots, delayed React state changes, animation dependencies, animated row/column dimensions, sidebar width animation or smooth table scrolling. Shared table geometry, scroll, filter/sort results and resize handles remain immediate. Respect reduced-motion preferences and avoid looping decorative effects. Reference: https://developer.chrome.com/docs/modern-web-guidance/guides/ui-behaviors/motion

### Unified motion policy

Use the existing motion tokens: 100ms micro-interaction feedback, 160ms content and dismissal transitions, 200ms drawer entrances. Prefer opacity and small transforms; no animated geometry, smooth-scroll overrides, or runtime animation dependencies for shared/virtualized tables, sorting, filtering, scroll restoration, sidebar width changes or inspector resizing. Native toolbar disclosures use feature-detected discrete content visibility transitions with instant-close fallback. Inspector close controls and Escape use the shared dismissal path; notifications fade before dismissal. Respect reduced-motion preferences; spatial motion and content fades are opt-in through `prefers-reduced-motion: no-preference`. Theme feedback is limited to shell surfaces and controls. Keep keyboard focus, semantic open state and single-scroll inspector layouts intact.

### Configuration section ownership

Group typed report sections by operational purpose, not vendor CLI parent path. Preserve backend section keys and source provenance. Use existing Security Profiles and Users & Auth category navigation for related configuration families. Other Configurations is a fallback for unmapped vendor keys and is hidden from the sidebar when it has no populated or deferred rows.

Config Diff runs automatically when a valid comparison file is selected or replaced. Keep retry available only after an error; removing the file clears the comparison. Do not require a redundant submit action.

TSF intake uses shared LinearProgress with a normalized 0–1 value, matching visual and accessible percentages, and independently loaded styles. TSF Health Check uses top-aligned responsive chart cards, shared lifecycle styles, and a contained evidence table. Preserve all observed metrics and source links.

TSF archive tree uses compact 28px rows, neutral folder/file icons, hierarchy guides, a full-path filter, bounded visible search matches and loaded-folder expansion. Preserve lazy directory fetching and avoid animating tree geometry.

TSF File Explorer uses compact secondary viewer actions, fixed metadata and pagination around the scrollable log area, sticky line numbers, optional wrap, and direct line navigation. Keep paginated rendering; do not introduce a full editor dependency.

### Dark theme palette

Use neutral graphite canvas, sidebar, surface and editor roles. Accent text and filled primary buttons have separate accessible foreground/background pairs. Decorative dividers use `--line-divider`; required control outlines use `--line-strong`. Dark custom colors change accent and selection roles without tinting neutral surfaces. Preserve semantic status colors, native color-scheme, visible focus and forced-colors behavior. Light palette remains unchanged.

Table and bordered property-grid separators use dedicated `--table-border`, `--table-header-border` and `--table-outer-border` tokens in both themes. Keep existing one-pixel grid geometry and virtualization; do not strengthen unrelated decorative dividers. Dark graphite uses a deeper canvas with brighter body and label text; unavailable values remain dimmer. Custom accents retain neutral surfaces and do not override table separators.

Contextual analysis tools belong in inventory toolbar actions, not inventory subsection tabs. Object Analysis opens a full-width workspace with a return action, retaining the underlying inventory and its filter/column state. Preserve existing analysis modes and on-demand requests.

Workspace-wide color preferences use a centered native modal dialog in the browser top layer, not an anchored sidebar disclosure. Keep a 320px maximum width, zoom-aware viewport clearance, compact wheel, live preview and automatic saving. Escape, backdrop, close and Done dismiss without undoing saved colors; restore trigger focus. Use shared motion tokens and no arbitrary stacking overrides.

Large report inventory uses a continuous flex/min-height:0 chain through the visible inventory host; hidden Object Analysis inventory must not activate the desktop fill layout. The table owns vertical scrolling, and its footer and toolbars remain outside the scroll region. Equivalent immutable row arrays do not reset virtual scroll; hidden viewport measurements are ignored. Preserve 35px row geometry and bounded rendering.

Object Analysis is an inline configuration-wide address view: retain primary Objects tabs, hide only inventory content, close on subsection selection, and restore inventory on dismissal. Use compact context strip, MetricGrid, coverage disclosure, toolbar exports and paginated fixed-height tables. Open multi-object and reference evidence in the shared inspector, never inside bounded table cells.

Route Lookup is an inline contextual tool for supported Interfaces & Network inventories. Keep primary subsection navigation and inventory state, expose the action in normal, deferred and SD-WAN views, and use Close Lookup to dismiss. Inputs remain vendor-specific; label results as configuration evidence and avoid inferring operational forwarding.

High Availability uses the same bordered horizontal key-value grid as other Overview properties for enabled, explicitly standalone and unreported states. Do not duplicate standalone status in a badge or infer operational HA role from static configuration. Show unknown mode as Not reported.

Diagnostics coverage and source inventory use counted status filters instead of combined legends. Preserve raw backend classifications and export values; display sentence-case labels, neutral successful states, muted absent states and semantic text for review or parse failures. Hide unknown path columns by default in extraction coverage, retaining column selection and details. Empty coverage lists render as a dash.

### Interface inventory colour restraint

Only interface inventory and interface topology views use the three-accent convention: blue for switch/aggregate, purple for VLAN/sub-interface, and amber for reported issues or partial-source review. Issue/review takes precedence. Use a 3px leading table-cell accent or topology-node border, not coloured row fills or pill badges. Keep type and status as ordinary text; explicitly disabled status is muted, not treated as a failure. Tunnels, VPN records, loopbacks, zones and physical interfaces remain neutral unless a reported issue exists. Render a flat, non-interactive legend only for accent categories present in the section. Retain explicit issue text and hierarchy controls, selected/hover states, existing row geometry, and both themes. Other inventory sections use neutral rows and semantic text without topology accents.

### Neutral configuration inventories

All configuration inventories use neutral table rows by default, including identity, WiFi & Switch, System & Logs, security profiles and newly introduced vendor sections. Remove legends for explicit action/status columns. Colour only policy actions (allow green, deny red), reported reference or coverage review (amber) and explicit invalid/failed evidence (red). Disabled configuration is muted; ordinary types, NAT direction, routing protocol, tunnel type and normal states are plain text. Do not infer a fault from a deny policy, blackhole route or static configuration status. Preserve explicit text for warnings even when issue columns are hidden. SD-WAN membership uncertainty uses amber; VPN configuration health retains its established findings and evidence. Disabled and unverified account or MFA status are muted, not security findings by themselves. Certificate expiry retains its own evidence-based tone.

### Sanitization workspace

Reuse the shared file upload, form, metric, subsection, filter and fixed-height table components. Collapse setup after a successful run; Edit settings clears the old result before another run. Keep desktop result panes bounded with the same flex/min-height chain as report inventory, using natural scrolling for constrained viewports. Use theme-aware code surfaces and wrap long lines. Hide raw removed lines and original diff context in the UI; original redaction mappings and map exports require explicit opt-in. Full anonymization exports use a neutral filename. This is presentation-level confidentiality, not an API authorization or leak-scan guarantee; preserve sanitizer processing and API contracts.

### Portable CLI workspace

Use the same setup/result separation as Sanitize Config. A native preset selector and compact, non-virtualized category table expose selection and portability risks; unknown entry counts remain unavailable until the first generation. Editing settings hides prior output while retaining source discovery metadata; replacing the source clears source-specific VDOM and interface mappings. Use shared primary/secondary tabs, metrics, filter controls and resizable guarded-secret DataTable. Render one active CLI viewer with line navigation, theme-aware editor roles and a bounded scroll region. Preserve exact CLI copy/download, dependency order and warnings; never imply target compatibility is guaranteed.

Align the expanded sidebar logo with the left gutter, center the wordmark independently between equal-width side tracks, and keep the collapse control right-aligned. Preserve the centered vertical stack in collapsed mode and left-aligned navigation.

### Editor-first tool results

Portable CLI and Sanitize Config use a shared tool-result header slot in the workspace PageHeader (with an inline fallback), a compact warning/action toolbar with expandable details, and a textual summary footer in place of large metric grids. Retain shared navigation, merge active category metadata into the search toolbar, and let the active viewer/table fill remaining height. Warnings remain accessible; never treat generation success as target compatibility or guarantee anonymization. Preserve exact copy/export and mapping consent behavior.

### Workspace-wide AI

Ask AI is a shared topbar action, independent of a loaded configuration or Excel export. The same lazy chat panel uses source-scoped evidence for Read Config and bounded, primitive metadata snapshots for other modes. Show the active mode and disclose whether result context is available. Mode changes reset conversation; source/result revision changes invalidate prior history. Never publish full sanitizer results, mapping originals, raw CLI, migration commands, or live collection connection fields. Provider credentials, authentication and deployment policy remain shared and unchanged.

### Compare Config

Keep comparison under Overview with automatic same-vendor upload. Collapse intake after comparison into a compact baseline/comparison header, counts, coverage disclosure and one searchable, resizable virtualized table. Use structured before/after fields when available, retain legacy details for Junos, and disclose partial coverage and truncation. Added/removed/modified/moved are change records rather than unique-object counts; ambiguous identities require review. CSV exports available filtered rows only. Do not present an empty diff as full configuration equivalence.

### AI panel lifecycle

Lazy-mount the AI controller on first open and retain it in memory while its dialog is hidden. Preserve the pending request, elapsed time, current conversation and draft on close/reopen. Show processing/unread status in Ask AI; allow drafting but not concurrent sends. Explicit source/workspace resets and result identity changes invalidate old contexts. Read-only state recovery may retry a busy session without replaying questions. Do not persist message content to browser storage or change provider credential policies.

### SD-WAN workspace

SD-WAN uses one flat navigation row (Overview, Members, Rules, Performance SLA, References). Show one selected scoped configuration at a time; the Overview displays only configured zone/member links and explicitly separates unresolved or omitted membership. Policy/route consumers belong in a searchable shared DataTable with on-demand evidence retrieval. Do not nest generic list/diagram controls or render consumers as cards. Use one bounded scrolling content area on desktop with natural flow in smaller windows; never infer live health or default membership from omitted fields.

Compare Config intake uses an unboxed compact baseline row, one full-width shared FileUpload, and a short scope note. Replace file reopens intake with a return-to-results option; cancellation retains existing results. After upload, use the existing compact comparison header and place CSV alongside search and filters. Show Impact/Security navigation only when real backend evidence is available.

### Convert Config review and results

Use two visible states (review and results), with target selection in the existing sidebar and a fallback outside the shell. Review is an inline candidate summary and compact action rows; open mapping, target evidence, planned items or advanced settings one at a time. No default category chips or stepper. Mark suggestions as unverified, show missing inputs, and retain revalidation and selective-export gates. Results prioritize the generated preview, one native download action, flat shared tabs, secondary exports in a disclosure, and a compact footer. Keep all conversion artifacts and offline-validation warnings accessible; never imply a generated candidate is a deployable replacement. Place the compact secondary CSV button beside existing Review and Review records filters. Export every matching original record, not only rendered or grouped rows; disable the button for empty results, active exports or stale planned review. Reuse the existing toolbar, button and save path; do not add a modal or redesign the layout.

### Supported formats

The shared upload landing uses an adaptive supported-format grid (auto-fit, 170px preferred minimum, bounded by the container width). Available vendors fill desktop rows without reserved slots and wrap at narrower widths. Keep the existing card typography and spacing; do not hardcode the vendor count.

### Semantic status text across workspaces

Use `StatusText` or the shared `.inventory-tone-*` text utilities for passive values. Normal configuration and operation states are neutral; disabled or unavailable states are muted; amber marks uncertainty, missing input and review; red marks explicit failures, unsupported dispositions or critical findings. Green/red policy actions describe decisions, not errors in themselves. Preserve the three interface accents and their conditional legend. Do not use colour alone or turn passive statuses into controls. Keep `Badge` only for genuinely useful non-inventory labels. Interface accents are the sole generic inventory-row colouring and interface legends are the sole generic inventory legends.

Security audit, validation, exposure, lifecycle and inspector views retain labels and evidence; use text severity and reserve colour for actual findings. Configuration exposure and observed reachability stay separate; valid certificates and healthy lifecycle results do not need pills. Conversion review retains exact classifications, approval and partial-export safeguards; operations such as CREATE or REUSE are neutral, not deployment success. TSF retains real utilization charts and health findings; diagnostic lookup shows the final outcome and meaningful step text without full-row fills. Maintain fixed table geometry, sorting, filtering, existing exports, hierarchy controls, accessibility and both themes. Inventory widths omit decorative badge padding.

### Report navigation density

Hide confirmed empty source subsections automatically; never render an empty-tab toggle. Retain positive deferred counts and configured records, including SD-WAN settings with no service rules. Choose an available subsection when a saved choice becomes empty. Keep functional tools available independently of configuration row counts, and use Diagnostics & Coverage for absence, unsupported records and extraction evidence. Move the interface legend into the wrapping filter toolbar (including the diagram). Report sidebar counts are plain right-aligned text; preserve semantic audit/PM count colours and a visible inset keyboard focus ring. Keep native subsection scrolling, with a compact scrollbar in WebView2/Chromium.

### Workspace scroll ownership

The application shell is the only viewport-height boundary, using dynamic viewport height and the current application zoom. A visible primary result declares `data-workspace-viewport="fill"` (or `layout="fill"` for DataTable); TSF's independent adjacent panes declare `split`. The shell marks the active ancestor path, allows controls and footers to take their natural size, and assigns the remaining space to the primary viewport. It measures actual table header and row geometry before accepting fit mode. Do not introduce independent `vh` table caps, guessed header offsets or forced minimum result heights. ResizeObserver handles changes to wrapping controls and sidebar width; viewport resize and zoom trigger reassessment. If controls consume the available space, or several primary results coexist, the workspace falls back to natural flow. Flow tables use bounded pagination (50 rows by default) and local horizontal scrolling; full-filter CSV exports remain independent of the visible page. Keep existing virtualized row geometry in fit mode. Forms, singleton settings and multi-part analysis results use natural document flow. The phone inspector fills the viewport and owns its content scrolling. Adjacent split panes, dialogs and bounded popovers may scroll independently; avoid nesting vertical result scrollbars. Test portrait and landscape sizes, toolbar expansion, zoom, hidden tabs, multiple results and virtualized inventories before merging.

### Empty inventory records

Distinguish missing fields from missing records. Structural empty containers do not create inventory rows; explicit false, zero, named records and review evidence remain. FortiGate empty routing CLI containers are retained in source inventory and extraction coverage, not typed routing configuration. Legacy metadata-only routing rows may be suppressed only when same-scope empty-section evidence confirms absence. Deferred counts are provisional until a successful fetch; an empty completed result replaces the advertised count. Keep schema-required columns and export evidence; omit unreported optional routing and generic columns from defaults, not from the column chooser.

### Workspace header alignment

The shared page header occupies the full available inline width (including its gutters) in both fit and flow layouts. The title and filename group aligns to the start; actions align to the end and wrap naturally at narrow widths. Auto inline margins must not shrink the header inside the column-flex workspace. Do not use fixed header widths or positioning offsets.

### Consistent inventory terminology

Use `inventoryDisplayText` and `inventoryCellTone` for passive configuration values. The neutral table is the default, not a section allowlist. Render known statuses in sentence case, e.g. Enabled, Disabled, Unverified, Healthy, Warning and Critical; no passive pills, decorative dots or full-row colouring. Configuration health is distinct from live operational state. Keep policy-specific Allow/Deny colours and distinguish Pass, Exempt, Trust, Drop, Reject and other distinct vendor actions. Do not case-fold object names, comments, credentials, CLI strings or arbitrary configuration values. Preserve missing versus unverified evidence; never infer enablement or a default from an unreported field. Reference resolution uncertainty retains amber and expiry retains warning/error colour. Use a single typography for semantic text. Show automation action names where explicitly available, otherwise count the action entries, rather than displaying the number of fields per entry. Simplify navigation captions (VPN Inspector, FortiGate Phase 1/Phase 2, 802.1X, LLDP, QoS, DNS, NTP, HA) without renaming subsection keys, original values, CSV headers or Excel schemas. Filtering, sorting, evidence and exports remain based on raw records.

### Interface ordering

Default interface inventory order is natural name order (port1, port2, port10). The topology table and diagram sort roots and standalone interfaces by natural name; numbered logical siblings follow unnumbered siblings and use explicit VLAN tags or logical units, then natural name. A numeric suffix is used only for an identified sub-interface when no numeric field is reported. Do not infer VLAN IDs or topology links from names. Preserve scope, IDs, attachments, search context, collapse state and user-selected table sorting. This is a display order only: never reorder policy/NAT execution sequences or native configuration records.

### Security policy default columns

Keep complete vendor schemas and safe fields available in the column chooser, search, inspector and exports. Default access/security policy columns prioritize rule position/identity, traffic selectors, action and state (plus FortiGate NAT). Reveal additional match restrictions when reported and non-universal, and scope/policy context when ambiguous. Never cap columns at the expense of match semantics; keep existing saved choices and reset behaviour. Do not apply these defaults to NAT or specialized policy tables. Normalize status polarity only for presentation; preserve raw evidence.

### SSL-to-IPsec migration workspace

Use Review, Parameters, Migration CLI and Cutover tabs, with one active panel and persistent VDOM selector. Group existing warnings by topic without inferring blocking severity or dropping distinct evidence. Reuse MetricGrid, PropertyTable and DataTable; keep prose-heavy guidance in natural-height tables. CLI uses a searchable numbered preview and the shared workspace fill contract; partial phase views are previews only, and copy/download always use the complete original draft. Keep offline placeholders explicit and never imply migration readiness from a zero warning or policy count.

### SSL-to-IPsec two-step migration form

Use Configure and Output only. Inline configuration rows replace metric tiles and repeated warning cards. Keep source findings, advanced recommendations and policy selection collapsed. Generate a fresh scoped backend draft for edited parameters; never export a stale result. Output includes full CLI, parameters, FortiClient and cutover guidance. Authentication remains source-derived; draft policies remain disabled until manually validated.

### Packet Trace and diagnostic results

Use one natural-flow workspace: compact inputs, primary modeled decision, concise property table and processing evidence. Packet Trace uses a compact responsive endpoint/disposition strip, not a live forwarding diagram. Identify Local-In from source trace evidence even when denied or indeterminate; do not label the firewall's local target as an egress. Keep complete stage outcomes and details in a three-column natural-height table using shared table tokens. Show warnings as inline limitations and distinguish configured decisions from operational reachability. Only link loaded policy/interface records when their reported identity matches unambiguously; missing/deferred/ambiguous objects have no inspector action. Route Lookup and Policy Lookup use the same property table and configuration-only language. Keep simulator request contracts and evaluation algorithms unchanged.

Packet Trace ingress choices use the backend-derived configuration eligibility on interface preview rows. Filter by VDOM, group reverse-route candidates separately, and disable unavailable or ambiguous options with their reason. Legacy preview rows without eligibility evidence remain explicitly unverified. Do not restrict valid manual ingress to reverse-route candidates or equate configuration eligibility with live link state. A manually selected unique interface anchors the trace to its VDOM. Keep trace eligibility metadata out of inventory columns.
