# Frontend Architecture

The React/Vite frontend under `src/frontend/` is strictly presentation-only.

- `src/platform/`: Platform transport and desktop WebView2 bridge (`desktop/`). `utils/desktop.ts` is retained only as a compatibility facade for external imports.
- `src/features/report/`: Source report presentation, formatting, tables, validation links, and CSV exports (`presentation/`).
- `src/features/tsf/`: Palo Alto TSF Explorer UI.
- `src/features/sanitizer/`: Configuration anonymizer UI.
- `src/features/migration/`:
  - `adapters/`: Shared contracts (`contracts.ts`), field grouping and presentation normalization (`normalization.ts`), ASA review normalization (`vendorSuggestions.ts`), and pair adapter dispatch (`registry.ts`).
  - Per-pair directional modules (`<source>To<Target>/adapter.ts`, `migrationApi.ts`, `reviewSelection.ts`) delegating prepare/approve/build/download flows to backend endpoints.
  - Design tokens only in stylesheets (see `src/frontend/STYLE_GUIDE.md`); the retired `App.css` must not be recreated.

## Browser-local transport

The experimental Pages target uses the same frontend, API client and Flask application. Its early bootstrap intercepts API fetches and dispatches them to a dedicated Python WASM worker; it does not forward them to a remote API server. Vite's relative base keeps navigation within the project subdirectory. Browser-specific readiness handling permits file selection during startup; actual processing waits for the worker. The Pages footer displays the build identifier instead of the desktop updater. Ask AI opens a compact informational dialog without making a chat API request; all AI API routes remain blocked in the browser adapter.

Only versioned static runtime assets are eligible for Service Worker caching. Review CSV generation uses existing filtered presentation records and the shared file-save path. Browser migration artifact references and bounded result transfers remain transport concerns; planner validation and approval stay in Python. The detailed runtime contract and restrictions are maintained in the [browser runtime guide](../../browser-runtime/README.md).

## Shared layout and component ownership

- AppLayout, Sidebar and PageHeader provide one application shell. Feature workspaces reuse the Explorer layout (navigation, filters, shared DataTable and inspector) or Flat Content layout (structured ContentSection blocks and tool/workflow templates).
- Reuse shared templates in src/components/templates/ and primitives in src/components/common/. Keep CSS ownership in tokens, themes, primitives and component modules; feature CSS is reserved for domain-specific exceptions.
- Large shared tables use fixed 35px rows and frame-batched virtualization; native prose/evidence tables retain natural height. Config Assistant Markdown tables use semantic HTML headers, theme tokens and a horizontally scrollable wrapper; model output remains escaped and no raw HTML is evaluated. Keep row geometry, sorting, filtering and scrolling immediate; use the shared motion policy only for non-table interactions.
- See the [frontend styling guide](../../src/frontend/STYLE_GUIDE.md) for current visual parameters, accessibility, layout exceptions and Browser/WebView2 verification.

FortiGate EMS inventory counts only reportable connector entries. Command-free numeric slots remain in the extracted model and source inventory; explicit settings, unknown attributes and unset-only evidence are not silently hidden. Preview and Excel share backend classification; the existing empty-tab control exposes the zero-count EMS subsection. Configuration state does not imply live EMS registration.

## Relationship visualization

The VPN tunnel inspector includes a Relationships tab based on its existing configuration evidence. Address Object Usage and the object inspector expose a shared dependency diagram and existing list view for direct and indirect references. Address group inspectors also expose configured members and exclusions as a navigable diagram. The viewer uses bounded pages, native buttons, existing theme tokens and stable navigation IDs. Indirect references are grouped rather than inventing intermediate paths; configuration associations are not runtime or traffic-flow evidence. No new backend API or runtime frontend dependency is required.

The relationship viewer uses the shared compact TabBar for Diagram/List, explicit category selection and a selected-node evidence panel. The wide view uses a native modal dialog with container-aware layout; the compact view reflows without a graph dependency. Direct/indirect address reference pages are fetched together and use a single server pager. Group membership and exclusions use the same viewer rather than duplicating the original list. Category links represent associations, not unverified paths or packet order.

### Policy and NAT relationships (FortiGate and PAN-OS)

The existing policy and NAT row inspector exposes a lazy Relationships disclosure. Requests use the source/session-bound preview-section API with the exact selected record identity. The backend projects existing scoped vendor reference resolutions, including reference fields, direction, resolution status and stable target identities where supported. The viewer reuses the existing compact Diagram/List, selected-node details and expanded dialog.

NAT mappings use explicitly reported source/destination branches, addresses, pools, interfaces and port settings. They are configuration associations, not an effective translation or packet-processing simulation. Existing report review messages are shown separately. FortiGate VIP/group and pool records also expose explicit reverse consumers. Derived FortiGate NAT rows show their existing translation summary; additional reference evidence is available from the original policy or NAT objects. No new frontend runtime dependency, migration behavior, or initial full relationship graph is introduced. Other vendors are unchanged.

### Interface topology and FortiGate SD-WAN diagrams

Topology retains its existing table, filters and CSV behavior. FortiGate and PAN-OS can switch to a focused logical diagram using existing topology parent IDs, with bounded children, search and scope selection. The relationship evidence disclosure reuses the shared viewer, including explicit PAN-OS typed edges, reported associations and existing findings. It never infers physical cabling or live forwarding. Duplicate IDs are not used for links.

FortiGate SD-WAN retains its tables and adds a diagram for one selected configuration entry at a time. It uses explicitly configured member, zone, service rule, health-check and SLA references; unresolved or ambiguous targets remain non-navigable. The source-bound preview-section request returns explicit policy and static route zone consumers on demand, not effective rule matches. Omitted membership and live member health are not inferred. PAN-OS SD-WAN-specific visualization is deferred until its extracted evidence supports an equivalent domain model.

### Static route relationships

FortiGate and PAN-OS static route inspectors expose a focused routing context, destination, configured next hop and egress summary. Existing source/session-bound preview-section requests load explicit references on demand, using scoped route identities (including PAN-OS router and VRF positions). Related interface and router records are navigable when the original identity is known. Gateway subnet containment is derived only for literal next hops on resolved configured interfaces. It does not prove operational reachability, recursive resolution or route installation. Blackhole, dynamic gateway and next-router configurations are labeled separately. The existing route lookup result includes a compact candidate summary; its ranking and evaluation are unchanged. Dynamic routing protocol state and other vendors remain outside this phase.

### Authentication and security profile relationships

The existing identity inspector lazily requests its supported configuration dependencies and reverse consumers using the existing identity-reference API. The shared Diagram/List viewer only consumes reference metadata (name, section, scope, field, resolution status and record ID); it never reads raw credential fields. Source identity changes invalidate pending or loaded evidence. Resolved, uniquely identified policy consumers link to their original policy rows; remote access consumers without stable report identities remain descriptive.

Security profile diagrams reuse the existing profile projection and explicit reverse group membership. Direct policy assignments and profile-group-mediated assignments are distinct categories; the same policy may appear in both and is counted once by the backend. Policy enabled/disabled status is configured state, not a resolution or runtime inspection result. No new API or runtime dependency is required. Other vendors remain unchanged.

### HA and management access relationships

FortiGate HA and interface inspectors use source-bound selected-record evidence for heartbeat/monitor/management interface assignments and explicit same-VDOM local-in selectors. Administrator VDOM assignments are descriptive associations, not a login grant. PAN-OS HA uses already extracted dedicated port assignments and whitelisted cluster settings. PAN-OS management profile and interface inspectors use scoped profile references; the management system settings view displays only explicitly reported service controls and permitted IP entries. No peer devices, runtime cluster state, rule evaluation or effective management access is inferred. All views use the existing shared relationship viewer; no new frontend dependency.

### Relationship stabilization (S2–S5)

The generic `RelationshipInspector` replaces the earlier policy-specific name. Policy/NAT, static routes, HA and management access retain domain-specific presentation models. Identity and SD-WAN use the same `useRelationshipEvidence` request lifecycle: no request until opened, cancellation on selection/source change, vendor/section/record/source isolation, explicit retry, and no new cache. The existing API and request keys remain unchanged. Singleton HA/system settings expose the same inspector disclosure, while interface navigation resolves the merged topology identity rather than a name.

The common viewer preserves category selection by label, resets occurrence paging when switching categories, uses per-category totals, provides a flat list alternative, and presents normalized status labels without modifying source codes. Native dialogs, shared TabBar controls, existing design tokens, copyable details, visible focus, container queries and coarse-pointer target sizing follow the repository style guide and modern web guidance. Solid/dashed/dotted connectors describe direct/indirect/associated evidence, not packet traversal. Runtime conclusions and unresolved navigation remain excluded.

Scope: FortiGate/PAN-OS relationship coverage only. Source-level review does not establish WCAG conformance, effective firewall behavior, or successful full application builds. Full backend/frontend regression (S1), representative large-config measurements (S6), actual browser/WebView2 testing (S7) and merge-readiness review (S8) remain separate gates.

### Logical topology overview (T1–T9)

Topology starts with a scoped overview instead of implicitly focusing the first interface. The segmented Table/Diagram control, search, scope/type selectors, Route Lookup and zoom controls share the main toolbar. Table filters, virtualized rows and CSV remain unchanged. Hierarchies use only reported parent identities, grouped as connected logical trees; standalone records are grouped by scope/type without invented links. Cyclic edges are withheld. Search/type filtering retains matching context. Six groups are mounted per page, with at most twelve child records plus the hierarchy root per group. Off-page parents are explicitly named, not connected to an unrelated root.

Selecting a node highlights its immediate visible hierarchy and shows one contextual detail panel with existing reported associations/findings and navigation. No nested generic relationship diagram is rendered. The expanded native dialog preserves the same overview state, and Fit width resets responsive zoom to 100%. The shared segmented view control is also applied to SD-WAN and generic relationship viewers. Configuration evidence does not prove physical cabling, live connectivity, or forwarding.

### Topology layout stability

Selecting a topology node opens a non-modal native popover inspector without changing the diagram's available width or group positions. The inspector has a bounded width and independent scrolling; close/Escape restores focus without scrolling the canvas. The grouped overview uses independent column packing, compact node labels and continuous CSS hierarchy rails with a shared indent and anchor, terminating at the final child. Per-group collapse remains available; the bulk action is removed.

FortiGate tunnel interface rows and IPsec Phase 1 definitions are separate source records, even when their scoped names match. Interface inventory enrichment does not overwrite a Phase 1 row. The diagram distinguishes both record types and does not discard either record. Valid IPv4 address/netmask pairs are formatted as CIDR for display only.

### Task-focused configuration inspectors

The shared ReportDetails drawer exposes fixed Details, Relationships (when supported), and All Fields tabs, with an additional Analysis tab for supported address overlap analysis. Only the active tab is mounted, so selected-record requests are initiated on demand. Findings retain their dedicated validation view. The existing specialized VPN, topology and SD-WAN workspaces remain intact. All Fields uses existing sanitized detail groups, searchable by field name or reported value, with optional empty fields and bounded top-level paging. Its source view is sanitized report fields on the current page, not raw device configuration.

The shared relationship viewer defaults to a flat list, omits zero-evidence categories without inferring complete coverage, and provides category selection, local search, pagination, and direct navigation where resolved. Server-paged reference searches are explicitly page-local; full backend occurrence totals and pagination remain unchanged. Diagram mode remains optional, with a selected-node panel only when a record is selected.

PAN-OS Interfaces and Topology default columns prioritize interface name/type, IP/prefix, VLAN (when configured), zone, virtual router (when present), and configured interface-management access. Scope appears for multiple source scopes. Extraction status and full management profile evidence remain selectable and available in details. Management access resolves only a unique same-scope profile; unresolved or ambiguous references are shown as Unknown, never as disabled. This represents configured services, not verified reachability or the dedicated management port.

## TSF investigation workspace

TSF panels retain their state for the active archive session after first use. Source jumps offer a return action and restore focus to the originating control. The evidence basket uses file and line ranges, retains selections across searches, and is limited to 200 excerpts. Session replacement or closure discards this in-memory state. Evidence is never stored in browser storage.

Running Configuration opens an explicitly selected candidate through the normal Read Config report. The original TSF session remains available for return navigation. Comparison archives are released when the panel closes. Embedded previews are excluded from workspace persistence.

The evidence bundle submits source references and the engineer's report fields to the authorized export route. Text, Excel, Word and PDF downloads use the shared desktop and browser transfer flow. The workflow is documented in `docs/development/tsf_investigation.md`.
