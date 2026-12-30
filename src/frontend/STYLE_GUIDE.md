# Frontend Style Guide

FMT is a configuration inspection and engineering tool. Optimize for **clarity, information density, evidence fidelity and predictable interaction**, not decorative dashboards. Use Material Design 3 principles for hierarchy, adaptive layout and interaction, without adopting another UI framework.

## 1. Design system and ownership

- Reuse before creating: one shell (`AppLayout`, `Sidebar`, `PageHeader`), existing templates in `src/components/templates/`, primitives in `src/components/common/`, and shared report presentation helpers. Extend an existing component only for a demonstrated common need; avoid wrappers, vendor-specific styling forks and speculative abstractions.
- CSS ownership: `src/styles/tokens.css` (theme-independent typography, spacing, dimensions, shape, motion) → `src/styles/themes.css` (complete default light palette and dark overrides) → `src/styles/primitives.css` → owning component CSS module (`AppLayout.module.css`, `Sidebar.module.css`, `PageHeader.module.css`, etc.) → genuinely domain-specific feature CSS. Keep `App.css` and `AppShell.css` retired. Use verified existing tokens; never invent token names or duplicate theme palettes. Component code and tokens are the source of truth for exact geometry.
- Use shared `Button` with explicit `variant` (`primary | secondary | outline | text`), `size` (`standard | compact`) and `iconOnly` props; do not pass variant classes in `className`. Keep native `<a>` links, `<summary>` disclosures and specialized controls semantic.
- Use `FormGrid` and `.ui-form-field` for standard multi-field forms; preserve native `<form>`, `<label>`, `<fieldset>`/`<legend>` and input semantics. Exclude checkboxes, radios, range, hidden and file inputs from text-control geometry.
- Use shared `AlertBox` compact mode for inline notices, with content-sized shared `Button` actions and optional dismissal; `ErrorBanner` is a thin urgent wrapper over `.ui-alert.ui-alert-danger`. Keep `Toast` for transient non-critical feedback, `LoadingState` for indeterminate waiting and `LinearProgress` for measurable fractional or indeterminate progress. Routine updates are neutral information; reserve warnings and errors for actual interruptions. Keep recovery actions available until resolved.
- Group with typography, alignment, spacing and visible separators before adding containers. Use flat, solid surfaces; avoid nested cards, repeated outlines, hero panels, decorative badges, gradients and blur.
- Keep light and neutral graphite dark themes equivalent. Use semantic text, surface, border, accent and focus tokens.

## 2. Layout and navigation

Use two base layouts:

| Layout | Use | Shared primitives |
| --- | --- | --- |
| Explorer | Inventory, audit, diagnostics | `ReportTableLayout`, `ExplorerTemplate`, `TabBar`, `FilterToolbar`, `DataTable`, inspector |
| Flat content | Overview, forms, analysis, workflows | `ContentSection`, `PropertyTable`, `FormGrid`, `ToolRunnerTemplate`, `StepWorkflowTemplate` |

- One page title, full-width header, contextual filename and right-aligned actions; wrap naturally on small screens. Keep primary subsection tabs underlined, secondary controls compact and visibly selected. Avoid duplicate titles, redundant toolbars and empty navigation.
- The Objects inventory is the canonical table composition. Use `ReportTableLayout` for table-oriented report stacks: optional independent compact category row, shared `FilterToolbar`, result/inspector and footer. Never place a category `TabBar` inside the toolbar filters or actions slot; its scrollable strip requires a full-width row. Use the existing shell subsection navigation and DataTable fill contract. Do not add empty category rows, redundant captions, or new feature-specific stack spacing. Preserve specialized property and workflow layouts.
- Group sections by operational purpose, not vendor CLI hierarchy. Hide confirmed empty sections, preserve deferred counts until resolved, and keep tools accessible independently of inventory counts.
- The shell owns viewport height. Let headers, filters and footers take natural space; a visible primary result uses the shared `data-workspace-viewport="fill"` / DataTable fill contract. Use the existing split contract for adjacent panes; fall back to natural flow when space is insufficient. No hardcoded viewport offsets, independent table height caps or nested vertical scrolling.
- Use responsive CSS grid, flexbox and container queries. Share the same UI across desktop WebView2, static web and PWA. Preserve functional layout at narrow widths, zoom and touch input.

## 3. Tables and information density

| Element | Nominal desktop target |
| --- | --- |
| Workspace header / gutter | 48px / 16px (12px mobile) |
| Primary tabs / secondary categories | 32px / 28px |
| Controls (compact / standard / comfortable / touch) | 32px / 36px / 40px / 48px |
| Inventory body / sticky header / footer | 32px minimum / 36px minimum / 24px |
| Inventory cell text | 13px / 400 body, 13px / 600 header, 12px mono; four-line ordinary-cell budget |
| Typography scale | 12px / 13px / 14px / 16px / 20px / 24px (unitless line heights) |
| Shape scale | 0px tables, 4px controls, 8px panels, 12px dialogs |
| Spacing base | 4px scale (`--space-1` through `--space-12`) |
| PropertyTable rows | 32px minimum; natural height; 8px 12px padding (`--property-padding-block` / `--property-padding-inline`); 13px / 500 labels, 13px / 400 values; 4px radius |
| Inspector rows | `PropertyTable columns="single"` for top-level read-only groups; compact nested evidence rows where recursion requires it |

- Use shared `DataTable` for structured inventory: explicit sensible default widths, visible one-pixel grid borders, sticky header, resizable columns, bounded rendering, raw-value sorting/filtering and full-value inspection. Prefer the most useful default columns without hiding material match restrictions. Preserve column preferences, complete exports and original policy/NAT execution order.
- Use native tables for short or prose-heavy evidence; let long guidance wrap fully. Use `PropertyTable` (backed by `PropertyTable.module.css` and `data-property-value` for desktop selection) as the sole read-only key-value renderer in both `auto` and `single` layouts, not separate cards or duplicate key-value grids. Interactive metric tiles and editable forms stay separate from `PropertyTable`. Preserve dedicated table border tokens in both themes.
- Preserve measured virtual rows, stable offsets and frame-batched scrolling/resize. Do not animate row geometry or introduce independent layout measurement. Small results stay content-height; flow tables use bounded pagination. CSV exports include matching original records, not merely the visible page.
- Interface hierarchy and natural name ordering are presentation only; never infer VLAN IDs, links or scope from naming conventions.

## 4. Shared configuration inspector

- Reuse `ReportDetails`, `useInspectorDialog` and the shared relationship viewer. Desktop is a resizable non-blocking right drawer (report default 480px; standard resize range 320–600px); expand the same drawer when necessary. Narrow workspaces (760px or below) use a full-width modal with one scrolling content area.
- Keep identity, previous/next, expand and close in the header. Use Details and References where supported; add specialized tabs only for distinct tasks (e.g. related address ranges). Mount evidence requests on demand.
- Prioritize actionable configuration and findings. Use compact label/value rows, visible separators, natural wrapping and selectable text. Avoid repeating identity, equivalent aliases, self-references or identical nested settings. Deduplicate only equivalent evidence; retain original sanitized fields, search, empty-field inspection and report JSON in the advanced disclosure.
- Show actual references and topology dependencies before secondary management associations when available. Use grouped flat reference lists, counts, shared descriptions only when identical, direct navigation for unambiguous targets, and bounded paging/search. Label page-local searches honestly. No generic category diagram, selected-node panel or nested expanded relationship modal.
- Keep meaningful route paths, NAT transformations and topology/flow visualizations only when they communicate more than a list; never imply live forwarding from configured associations. Preserve scope, evidence, unresolved references and distinct findings.

## 5. Evidence and semantic language

- Naming: use `fieldLabel` for full semantic labels and `tableColumnLabel` for inventory headers. Centralize common acronyms/labels in `presentation/columns.ts`; use contextual overrides in `schemas/columns.ts` only for differing meanings or compact table headers. Keep source keys, object names and evidence unchanged; Excel retains explicit schema headers with equivalent terminology.
- Presentation is not vendor analysis. Reuse `inventoryDisplayText`, `inventoryCellTone` and `StatusText`. Preserve raw values, IDs, ordering, source provenance, false/zero and distinctions between missing, disabled, unsupported and unverified. Never infer omitted defaults or manufacture relationships.
- Default to neutral rows and passive text. Muted: disabled/unavailable. Amber: review or uncertainty. Red: explicit failure/critical finding. Policy allow/deny colors describe decisions, not health. Use sentence-case known statuses without altering arbitrary configuration names or CLI.
- Interface inventory/topology alone uses the existing three leading accents: blue switch/aggregate, purple VLAN/sub-interface, amber issue/review (precedence). Show only applicable legend entries. No generic row fills or passive status pills.
- Offline diagnostics report modeled results, not verified reachability or session state. Separate configured policy, forward NAT, expected reverse session translation and return-path uncertainty. Link only uniquely resolved source objects. Never imply deployment readiness, safe deletion or effective authorization from incomplete evidence.

## 6. Specialist workflows

Reuse the base layouts and existing domain components; do not generalize a one-off need prematurely.

- Overview: flat adaptive assessment and bordered property/summary grids; independent loading states. Audit: shared explorer, scoped filters and evidence inspector.
- Upload and comparison: shared adaptive FileUpload; avoid redundant submit actions. Preserve coverage, ambiguity, original ordering and scoped CSV.
- Conversion, SSL-to-IPsec, Portable CLI and sanitizer: compact setup/review and output, one active viewer, explicit warnings and approval gates. Edited inputs invalidate stale results. Copy/download exact complete artifacts, not partial previews; preserve redaction consent and confidentiality.
- TSF: retain lazy archive tree, bounded log paging, sticky line numbers and real metric charts; no full editor dependency.
- Ask AI: shared source-scoped panel, lazy mounting, in-memory conversation and request state; invalidate on source/result changes. Never expose credentials, raw sensitive payloads or sanitizer originals.

## 7. Interaction, accessibility and verification

- Use native controls, `dialog` and `details` where appropriate, visible keyboard focus, correct semantics, predictable Escape/dismissal and focus restoration. Inline content disclosures share `.ui-collapsible` (`CollapsibleSection`) with immediate native expansion; `ToolbarDisclosure` remains distinct for anchored popovers. Toast notifications use a single auto-dismiss timer and immediate manual dismissal without reading CSS animation durations. Follow WCAG 2.2 AA: contrast, keyboard, reflow, 200% text resize and usable touch targets (prefer 44–48px on coarse pointers). Never rely on color alone. Keep configuration data selectable in WebView2.
- Use existing 100/160/200ms motion tokens for feedback and non-table transitions only; respect reduced motion. No animated table geometry, smooth virtual scrolling, delayed state/focus or runtime animation libraries.
- Before HTML/CSS/client behavior changes, follow the [Modern Web Guidance skill](../../.agents/skills/modern-web-guidance/SKILL.md); use generic queries without customer data. Consult [Material Design 3](https://m3.material.io/) and [WCAG 2.2](https://www.w3.org/TR/WCAG22/). Keep the [frontend architecture](../../docs/architecture/frontend.md) as the implementation/ownership reference.
- Verify relevant states, both themes, Browser/WebView2, narrow portrait/landscape, zoom, keyboard/touch, long values, empty/error/loading states and large table scroll stability. For virtual geometry changes, test representative 1k/10k/50k datasets and 70–150% application zoom. Check Safari/PWA on physical iOS when affected.

From `src/frontend`:

```bash
npm test
npm run lint
npm run typecheck
npm run build
```

Report actual checks and unverified hosts. Keep this guide strategic: update a rule only when a durable shared design decision changes; do not append feature-by-feature change logs or duplicate source constants.

### Frontend tooling

Use TypeScript 7 for project type checking, Oxlint for JavaScript/TypeScript and React correctness, and Vite for production bundling. Tests use the built-in Node runner and the shared `tests/support/moduleLoader.mjs` transformer; do not import the legacy TypeScript compiler API or introduce compiler-output text rewriting. Keep lint rules and test assertions intact when updating tooling.
