# Unified Offline Conversion Architecture

All six supported directional firewall conversion pairs execute through a single `ConversionEngine`, registry (`conversion_pairs`), REST API (`/api/conversion`), CLI (`fwmigrate migrate --scope`), browser-local transport, and frontend workspace (`src/frontend/src/features/conversion/`).

1. **Native Source Analysis (L1 `AnalysisCache`)**: `Vendor Source -> Parser / Adapter -> Immutable VendorConfig -> Relationships / Transforms -> DerivedViews -> Validation`. Reused directly without re-parsing.
2. **Supported Scope Filtering (L2 `ConversionCache`)**: Resolves active `ConversionCapability` handlers for the requested scope (`full`, `addresses`, `services`, `objects`), orders them topologically, and records inexpensive outside-scope counts without generating unrelated manual inventory.
3. **Unit-Level Execution & Caching (L3 `ConversionCache`)**: Each capability executes as an independent object, family, or atomic-group handler returning a typed pair-native `UnitResult`. Cache keys include session, source digest, pair, target version, converter version, family, capability `scope_identity_fn` (when scope-dependent, e.g. FortiGate `addresses` with/without VIPs), source candidate fingerprint, target settings, explicitly matched mapping inputs, and upstream `output_fingerprint`s (which include `UnitResult.payload`).
4. **Cross-Family Validation & Native Rendering**: Pair providers combine actual unit results directly inside `finalize()`, run cross-family semantic/reference/ordering checks, and render target-native CLI commands (`.set` / `.conf`). No pair falls back to a legacy full planner.
5. **Retained Session & Export (L4 `ConversionCache`)**: Outputs are retained per conversion revision. `GET /result` and `GET /export?revision=<n>&format=commands|bundle|report` perform zero semantic conversion, validation, or rendering and reject stale revisions with `409 Conflict`.

## Unified API

- `GET /api/conversion/pairs`
- `POST /api/conversion`
- `PATCH /api/conversion/<conversion_id>` (supports recursive nested mapping updates and unambiguous `null` key deletion; serialized with `RLock`)
- `GET /api/conversion/<conversion_id>/result`
- `GET /api/conversion/<conversion_id>/export?revision=<n>&format=commands|bundle|report`
- `DELETE /api/conversion/<conversion_id>`

All pairs emit offline candidates only (`offline_only=True`, `offline_candidate=True`, `destination_verified=False`).

## Scoped Unit Boundaries

- **FortiGate → PAN-OS 11.1**: 9 executable handlers (`addresses`, `services`, `schedules`, `topology`, `routing`, `nat`, `policies`, `vpn`, `dhcp`). `addresses` distinguishes `with_vips` (`full`) vs `no_vips` (`addresses`/`objects`). FortiGate JSON-array decision keys are explicitly matched per capability.
- **PAN-OS → FortiGate 7.4.6**: 6 executable handlers (`addresses`, `services`, `schedules`, `topology`, `nat`, `policies`). Preserves `plan_vpn()`'s `(items, tunnel_to_phase1, consumed_sources)`, `link_nat_and_policies()`'s updated policy list, generated `predefined_services`/`dnat_services`, and explicit `intrazone_fallback` behavior.
- **Cisco ASA → FortiGate / PAN-OS**: 3 executable handlers (`addresses`, `services`, `policies` atomic traffic group). Reuses cloned upstream naming and object/service bundles so newly generated inline traffic items never mutate L3 cache entries. Zero calls to legacy `plan_migration()`.
- **Check Point → FortiGate / PAN-OS**: 3 executable handlers (`addresses`, `services`, `policies` atomic traffic group). Reuses cloned upstream naming and object/service bundles so ordered-layer flattening never mutates L3 cache entries. Zero calls to legacy `planner.plan()`.

## Retired Legacy Infrastructure

The following legacy orchestration layers have been removed:

- `src/fwmigrate/application/migration/` (`design.py`, `execution.py`, `approval.py`, `artifacts.py`, `artifact_integrity.py`)
- `src/fwmigrate/conversion/workflow_registry.py`, `asa_offline.py`, `checkpoint_offline.py`
- `src/fwmigrate/conversion/fortigate_to_palo_alto/pipeline.py`, `coverage.py`, and `fortigate_review_coverage.py`
- Pair-specific `application/` directories for all six pairs
- Legacy `/api/migration/*` routes, wrapper `adapter.py` modules, and `src/frontend/src/features/migration/`

---

## Semantic and Safety Notes (Preserved)

### C3 — bounded NAT and VPN fidelity

- FortiGate → PAN-OS: support single AES-192-CBC/SHA-2 crypto proposals and exact minute/day lifetimes. Gateway authentication remains manual.
- PAN-OS → FortiGate: preserve explicit IKE/IPsec lifetimes and literal local gateway IP, preserve supported exchange/passive modes, block unknown or unsupported selectors, and block overlapping external VIP port intervals. A blocked phase 2 prevents treating the tunnel as a ready route mapping.
- ASA → FortiGate/PAN-OS: reject unsupported ordered crypto ACL exclusions, protocol/port-specific selectors and other constraints rather than widening selectors. Disabled entries are excluded. Multiple negotiation alternatives need peer-specific review. PAN-OS review reports formerly silent VPN omissions and uses distinct proxy IDs and route identities for expanded selectors.
- These are offline candidate improvements, not proof of packet equivalence or device readiness. Complex twice NAT, certificates, secrets, and unverified advanced VPN behavior remain manual.

### C3 — NAT ordering and reconciliation increment

- ASA → PAN-OS: retain an unknown match domain for every unrepresented source NAT rule; unknown order precedes all known rules in dependency checks. Do not treat destination translation as identity NAT. Restrict manual destination NAT to explicitly unidirectional, mapped-interface host translation without unverified route lookup or service clauses. Static PAT requires single ports; policy rewriting requires an exclusive address and exact service match and preserves NAT dependencies.
- ASA → FortiGate: preserve inactive outbound symmetry, reject unparsed PAT options, and detect public ownership collisions even when original private addresses are disjoint.
- PAN-OS → FortiGate: bounded explicit no-NAT rules map to central SNAT with NAT disabled, retaining ordered dependencies and blocking overlapping VIP or bidirectional translation. No-NAT is restricted to active IPv4 local rules, explicit unrestricted service, mapped zones and empty target baseline.
- Complex simultaneous source/destination translation, target policy insertion and deployment remain manual.
- FortiGate → PAN-OS: unknown or interface-dependent external VIP addresses participate in precedence review instead of being isolated into unrelated textual-address buckets. Distinct verified literal public hosts remain independently reviewable.

### M0 — FortiGate/PAN-OS destination correctness

Check Point source NAT and access-rule planning now rejects unknown enabled state/order, unknown NAT methods, missing match operands, unresolved UID references, and unverified explicit gateway placement. Recognized Any/Original service and translation operands are handled without inventing address objects. Active DNAT remains blocked until pair-owned policy/ingress equivalence is established; an incomplete active NAT rulebase blocks dependent security policies. This deliberately reduces previously unsafe candidate coverage. ASA packet match comparisons now include source ports, schedule uncertainty and address family; FortiGate-target subset checks also retain ICMP and direction restrictions. CTC AI remains optional advisory chat using existing bounded workspace counts, never an approval authority or automatic sender of configurations. No new provider calls, credentials, or live deployment paths are introduced.

### M1 — exact bounded match algebra foundation

The low-level interval partition helper compares two explicitly resolved, ordered labeled integer-box tables over a caller-supplied finite domain. It preserves first-match precedence and defaults, returns a concrete differing witness, and returns unknown on incomplete evidence or work limits. It is not a universal firewall model, nor does it evaluate NAT, routing, stateful reverse sessions or inspection. Pair-owned adapters must establish those semantics and representability before using a proof to approve any migration. No planner approval is changed by this foundation.

### M2.1 — bounded source-NAT precedence proof

FortiGate → PAN-OS now uses the exact ordered interval comparison to distinguish disjoint explicit IPv4 source domains in earlier no-SNAT and later SNAT policies, even when their mapped zones coincide. This is a sufficient source-domain separation proof, not full packet equivalence. Only unambiguous static hosts, subnets, ranges and non-excluding groups qualify; unresolved, dynamic, negated or unsupported selectors remain conservative. The source model is not modified. PAN-OS → FortiGate additionally recognizes equivalent single-host destination aliases in DNAT policy linking, rejects ambiguous address/service names during overlap proof, keeps reverse bidirectional NAT dependencies conservative, and blocks unproven translated-port or shared mapped-host policy matches. Mixed VIP policy splitting, full NAT ordering across lookup stages and device verification remain outstanding. CTC AI stays optional advisory only.

### M2.2 — bounded FortiGate VIP policy partitioning

Explicit active accept policies with NAT disabled, always schedule and built-in ALL service can split up to 32 destination operands into adjacent per-VIP security rules and a direct-destination rule. Each port-forwarded VIP retains only its own external service; direct operands must resolve to static IPv4 domains disjoint from every scoped VIP's external and mapped addresses. Unknown VIPs, duplicate public addresses, ambiguous names, negation, policy SNAT and other unsupported settings remain blocked. The fragments share source policy identity and mutual approval dependencies; validation rejects incomplete fragment groups. Existing NAT, zone, target conflict and predecessor checks still apply. This is a bounded translation, not a complete firewall packet-flow proof.

Verified source-default evidence may satisfy the explicit NAT-disabled and active-state requirements; omitted values without such evidence do not. Synthesized service-name collisions and excessive VIP inventory block splitting. Low-level rendering also propagates blocked dispositions across a partition and later overlapping rules, independent of the browser approval flow.

### M2.3 — bounded port-changing DNAT service reconciliation

PAN-OS → FortiGate generates a dedicated TCP/UDP service containing the original and translated single ports only for an otherwise supported, exclusive original-host policy bound to a unique VIP with match-vip-only and connected post-NAT egress. This uses Fortinet's documented VIP port-forwarding guidance (both ports in the service when they differ) together with Central NAT mapped-address policy matching. The translated service is dependency-bound and never replaces a shared source service object. Other active NAT must consist of explicitly ordered, disjoint destination-only rules; ranges, source-port restrictions, mixed SNAT/DNAT and unresolved services remain manual. Direct policies potentially matching a VIP's mapped host are now blocked when separation is unproven. Device-level verification of FortiOS 7.4.6 remains required, especially direct and wrong-port negative tests, routing and reverse sessions. References: https://community.fortinet.com/fortigate-3/technical-tip-configure-port-forwarding-using-fortigate-vips-98402 and https://community.fortinet.com/fortigate-3/troubleshooting-tip-central-nat-packet-processing-troubleshooting-steps-and-traffic-flow-211869.

Both original service references must resolve to the same source identity; unknown or blocked secondary VIPs and shared mapped hosts also block the changed-port candidate. No raw configuration is submitted to CTC AI by this operation.

### M2.4 — bounded FortiGate Central SNAT to PAN-OS

The planner consumes typed central-snat-map rows and independently captured explicit source mode/order evidence. In a uniquely mapped VDOM, active IPv4 unrestricted-protocol rows using distinct directly mapped static interfaces, exact static address references, explicit no-NAT or interface DIPP (port-preserve disabled) can generate ordered native PAN-OS NAT candidates. Policy-derived SNAT is suppressed when central mode is explicitly enabled. Atomic approval and validation dependencies prevent partial table export or dependent policy export. Unknown mode/order, VIPs, source zones, pools, port filters, IPv6, unknown state and source-port preservation remain manual. An empty or unverified table is retained as a blocked review item. Device-level routing, port allocation and session validation remain required. CTC AI is optional advisory only.

### CP0 — effective source traffic scope

Both Check Point target pairs consume a single selected gateway/package and ordered Drop-cleanup layer, require known policy/NAT completeness, compare the traversed and selected active rules, and resolve explicit installation targets with UID-first matching. Known non-applicable rules are counted and excluded; unresolved applicability, inline/multiple layers, automatic NAT settings or auto-generated rules block traffic conversion. Missing source evidence does not authorize a flat policy export. Unsupported families are reported separately. PAN-OS rule paths are rendered under native rulebase security/nat rules, and verified Drop cleanup explicitly overrides PAN-OS default rules as a dependency of active security policies. This is restricted offline candidate generation, not full policy equivalence. The reader's native models remain unchanged. CTC AI remains advisory.

### CP1.1 — exact static service and object lookup

Both destination pairs accept bounded comma-separated TCP/UDP destination ports and closed ranges, normalized to their exact union. FortiGate renders separate port-range values; PAN-OS renders the native comma-separated syntax and explicit validated source-port lists. FortiGate source-port translation remains deferred. Explicit inspection, session-timeout and unsupported match semantics remain blocked. Object and service lookups are UID-first, reject ambiguous names, preserve bare UID references, prevent a real object named Any from turning into a wildcard, and share address/group and service/group naming namespaces. Group cycles and blocked members remain manual. The legacy object migration fixtures now assert that traffic without gateway/layer evidence is not exported. Device acceptance is not yet verified.

### CP1.2–CP1.3a — static exclusions and bounded native services

Both Check Point destination planners materialize a group-with-exclusion as the exact static IPv4 include-minus-except set, using disjoint closed ranges (or /32 hosts), generated address objects and a native static group. Nested static groups and nested exclusions are supported. Only uniquely resolved source identities and verified IPv4 values are eligible; dynamic/FQDN, empty, IPv6, conflicting and cyclic inputs remain blocked. Bounds: 128 resulting intervals per group, depth 32, 50,000 resolution operations and 2,048 generated members per plan. Generated children are approval dependencies, not new source lookup aliases. Review destination names for conflicts before applying the offline export. FortiGate also supports one explicit source-port interval combined with up to 16 destination ranges and exact IPv4 ICMP type/code services; PAN-OS ICMP and schedules remain manual until application/timezone semantics can be established. No AI decision authority or automatic upload introduced. See Check Point R81.20 Network Groups and FortiOS 7.4 CLI custom-service reference. Candidate only; device acceptance still required.

The expansion work budget charges interval merges/subtractions as well as references; conflicting typed address fields and protocol declarations are rejected. Coverage reports expose generated exclusion members separately from original source objects. Target service reuse must not discard extra restrictions. This remains offline and does not alter the source reader or the UI.

### CP2.1 — restricted ordered access layers

Select All package layers in either Check Point destination workflow. Two or three complete network-only ordered layers with explicit Drop cleanup, no active NAT, no inline layers and explicit no-log Accept/Drop rules can be flattened using recursive first-match branches. Match intersections are accepted only when one resolved operand is Any or one set of identical object identities is contained by the other. Different object names alone do not prove disjointness; unrepresentable intersections block the complete traffic plan. Each parent branch receives its own Drop cleanup so earlier Accept does not bypass a subsequent layer. Expansion is capped at 128 active source rules, 512 output rules and 12,000 branch operations. The generated policy table is atomic at render/approval and cannot reuse individual existing rules. PAN-OS default Drop override remains required. This proves the modeled match/decision structure only, not implicit gateway rules, routing, inspection, logging or device acceptance. Official source semantics: https://sc1.checkpoint.com/documents/R81/WebAdminGuides/EN/CP_R81_SecurityManagement_AdminGuide/Topics-SECMG/Ordered-Layers-and-Inline-Layers.htm . Inline layers, partial address/service intersections, schedules, NAT and inspection remain deferred.

CP2.1 also proves disjointness and containment of verified static IPv4 address unions; a disjoint branch is omitted and a contained existing operand is retained. Partial overlaps requiring new address ranges and different non-contained service identities remain blocked. Generated cleanup requires an unambiguous built-in Any operand, and package layer order and per-layer cleanup identities must match the collected evidence.

The destination planners bind generated address Any operands to a dedicated 0.0.0.0/0 object instead of a dual-stack wildcard. The PAN-OS generated branches explicitly disable start/end logs for the no-log subset. IPv6 behavior is not claimed equivalent.

### CP2.2 — bounded inline access layers

The two Check Point target pairs can compile a single network-only ordered root with distinct one-level inline children. Verified traversal ownership, complete collection, explicit Drop cleanup for every layer, no active NAT and no-log Accept/Drop child rules are required. A matching inline parent evaluates child rules within its restricted match domain; a child cleanup terminates that branch and cannot fall through to a later parent rule. A nonmatching parent proceeds normally. Nested/shared inline layers, mixed ordered/inline packages and unresolved applicability stay blocked. Existing atomic selection, IPv4 wildcard and work limits apply. See the R81 guide Ordered Layers and Inline Layers. Device-level behavior remains unverified.

### CP2.3a — explicit transport-service intersections

Layer compilation can also prove disjointness or containment across differently named explicit TCP/UDP service leaves, including source-port restrictions. Proof uses finite protocol/source-port/destination-port rectangles; a contained existing operand is reused. Non-contained partial overlaps, dynamic or complex service definitions and unresolved service groups remain manual. Rectangle work is charged against the existing compiler limit. No generated service or address intersection objects are introduced by this increment.


### MC1–MC10 — coverage review and simplified naming

The shared Convert Config review presents Ready, Needs input, Manual and Reference only. These are display classifications, not signed approval states. The planned review defaults to Action required (Needs input and Manual); the final Review records tab defaults to non-reference excluded records. Other statuses are available through the respective filters. Coverage-only rows never enter selective approval. Explicit metadata/hardware paths are annotated as reference only; SSL VPN software checks may be reference only only when source SSL VPN has positively verified explicit disabled-state evidence. Absence of a known consumer is UNKNOWN, not proof of unused status. Positive scoped policy/group/portal references are shown as review evidence, not a complete dependency graph. WAF nested evidence and unverified wildcard/endpoint catalogs are grouped only in the review table; underlying records remain in the report and CSV. Coverage completeness, native artifacts, command rendering and signed approval gates are unchanged. The filtered CSV exports preserve original rows, technical dispositions, known reasons and dependencies without exporting raw configuration attributes or generated commands. Categories use Objects, Services, Interfaces & Zones, Policies, NAT, Routing, VPN, Schedules, Security Profiles, Authentication and System.

### Engineer-facing migration exports

The results Export menu contains Configuration (native output), Migration Report (.xlsx) and Migration Package (.zip). The report includes Summary, Mappings, Converted, Action Required and Reference sheets; source-derived strings are literal cells, and task progress/owner/remarks are editable. The combined package contains README.txt, Configuration/<native file> and Migration_Report.xlsx. Multi-file native vendor ZIPs are embedded byte-for-byte with their required bindings, scripts and integrity evidence. The shared menu does not generate the former technical JSON/HTML/CSV sidecar ZIP or repeated source workbook.

The standalone CSV button sits next to the existing filters in Review (before generation) and Review records (after generation). It exports all matching original rows, not just the virtualized or grouped table rows, as migration_planned_review.csv or migration_final_review.csv. The planned export requires a current validated review; the final export covers excluded/review records rather than included items. Empty results disable the button. Columns contain category, family, source/scope/target, review status, technical disposition, reason, available reason details and dependencies, and suggested next action. Formula-like values are escaped for spreadsheet use. Arbitrary attributes and generated commands are omitted. CSV is not anonymization: review sensitive names and descriptions before sharing with any AI provider. The export stays local and does not require a Python API call for CSV generation.

Native configuration filenames identify partial/selected scope; no-output candidates still offer the report and any available review CSV. Desktop file exports retain the shared native save/transfer path; package assembly explicitly requests bytes. Client-side packages and workbooks use the bounded stored ZIP helper without adding dependencies. Native artifact integrity verification and all offline validation gates remain unchanged.


### Unified offline migration contract (B1–B11 / C1–C13)

All six directional migration pairs operate strictly in `OFFLINE_EXPORT` mode (`destination_aware_available=False`, `deployment_available=False`, `destination_verified=False`).

- **Single HMAC artifact contract** (`src/fwmigrate/conversion/artifact.py`): Every generated artifact uses envelope type `<pair_id>_artifact_v2`, a single canonical `1200s` (20-minute) expiry TTL, explicit pair binding on verification, and HMAC-SHA256 authentication over canonical JSON binding `source_digest`, `draft_digest`, `planning_scope`, `selected_groups`, `command_count`, `command_sha256`, `is_partial`, and `report`.
- **Key lifecycle**: Signing keys are process-local ephemeral random bytes. Restarting the desktop/server process or routing across multiple worker processes invalidates in-memory client-held artifacts (fail-closed by design).
- **Shared offline validation** (`src/fwmigrate/conversion/offline.py`): Draft identity verification, `planning_scope` validation (`full`, `addresses`, `services`, `objects`), duplicate-key rejection, and dependency-closure checks are shared while pair-specific policy-ordering and NAT-precedence validators stay inside each pair package.
- **Bounded HTTP transport** (`src/fwmigrate/web_support/offline_migration.py`): Bundles spool ZIP and Excel output into `artifact_file_for_app(app)` with `limit_export_response` and `artifact_response` (returning `429` when busy and `413` over size limits).
- **Session-bound cache**: `cached_migration_review()` keys derived reviews by session ID, source evidence identity, pair builder module, and normalized options only.
- **Standardized frontend statuses**: All six adapters emit `READY`, `PARTIAL`, `NEEDS_INPUT`, `BLOCKED`, or `NO_CHANGES` (never reporting blocked/excluded configurations as `NO_CHANGES`).
- **Retired endpoints**: `/api/migration/recommendations`, `/api/migration/selection/expand`, and `/api/migration/status` are removed; `GET /api/migration/pairs` is the sole discovery endpoint.
