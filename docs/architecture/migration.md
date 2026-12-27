# Unified Offline Conversion Architecture

All six directional pairs use one conversion engine, pair registry and canonical options contract. Read Config owns source reporting and Excel export. Conversion produces offline candidates only. Destination verification remains false.

## Pipeline and ownership

```text
Existing source analysis -> canonical options -> retained output lookup
  -> on miss: resolve scope and mappings -> execute affected semantic units
  -> validate dependencies and render -> retain revision-bound output
  -> configuration / CLI / export
```

The source analysis cache owns immutable parsed evidence. The conversion cache owns bounded, session-isolated semantic units, assembled output and revision-bound sessions. Keys include source and session identity, pair and version, scope, options, resolved inputs and unit dependencies. Dependencies use cache-local generation identities. Rebuilding an evicted unit conservatively invalidates its downstream units. Cache entries expire and may be evicted. A result that cannot be retained is rejected.

Each pair owns its semantic handlers and final validation. The engine resolves once per uncached run. Browsing, CLI retrieval and export reuse retained output. The frontend keeps the controller for the active source in memory while switching workspaces. Source replacement releases the session. Returning to conversion checks the retained session.

Convert Config starts automatically for a single destination. For sources with multiple destinations, selection starts conversion. The workspace uses full scope and offers optional mapping overrides with explicit apply and reset. Internal API and CLI callers can still select a scope. Effective mappings carry provenance and reasons. The workspace and JSON export share the retained `evidence` projection containing items, mappings and diagnostics. Candidates remain offline and destination-unverified.

## API and CLI

- `GET /api/conversion/pairs` lists pairs and capabilities.
- `POST /api/conversion` accepts source evidence, pair, scope and optional `options`.
- `PATCH /api/conversion/<id>` accepts a revision and optional scope or options patch. Null removes an explicit option.
- `GET /api/conversion/<id>/result` returns the current workspace result.
- `GET /api/conversion/<id>/cli?revision=<n>` returns complete retained commands.
- `GET /api/conversion/<id>/export?revision=<n>&format=commands|report|bundle` returns native configuration, JSON report or a ZIP containing both.
- `DELETE /api/conversion/<id>` releases the session.

Example request body

```json
{
  "source_id": "existing-evidence-id",
  "pair": "cisco_asa_to_fortigate",
  "scope": "full",
  "options": {"interface_mapping": {"inside": "port1"}}
}
```

CLI and export reject stale revisions. All session operations require the owning source session. Scoped output retains the partial filename even when the selected scope succeeds. Reports retain findings and offline candidate metadata.

The CLI accepts the same options via `fwmigrate migrate --options path/to/options.yaml`. Use `--scope full|addresses|services|objects` and a supported source and target pair. The output directory receives native commands and a JSON report.

## Semantic boundaries

The providers are `fortigate_to_palo_alto`, `palo_alto_to_fortigate`, `cisco_asa_to_fortigate`, `cisco_asa_to_palo_alto`, `checkpoint_to_fortigate` and `checkpoint_to_palo_alto`. Each retains its own validation and native rendering. Unsupported or ambiguous source behavior remains blocked or reviewable.

### FortiGate to PAN-OS site-to-site VPN candidates

The full conversion scope uses one offline planner for static IPv4 route-based
VPNs. It requires explicit source behavior and mapped egress, tunnel interface,
VSYS and virtual-router ownership. If a linked source tunnel interface record
is absent, a held target placeholder can preserve the Phase 1 identity without
inventing source addressing, zone membership or routes. Duplicate or incompatible
interface records remain blocked. Source extraction recognizes native backup structure using a firmware header,
numeric configuration revision, corroborating build or scope metadata, and
closed scoped VPN tables with independent configuration context. Header
whitespace and numeric build padding are accepted. Global backups require an
interface inventory; explicitly wrapped single-VDOM backups may omit global
tables. A valid individual VPN edit can use documented defaults even when
another edit in the same VDOM requires review. Conflicting headers, ambiguous
table ownership, duplicate edits and non-snapshot records remain provisional.
The existing FortiOS 7.2.13 and 7.4.6 resolver remains the semantic authority.
This is structural evidence, not proof that a backup is unedited or device
verified. Reports expose native_backup_vdoms, vpn_snapshot_record_count and
native_backup_rejections in the VPN unit summary. No manual confirmation
is needed and stale saved confirmations remain ignored. See Fortinet's
[backup header examples](https://community.fortinet.com/fortigate-3/technical-tip-upload-config-from-another-vm-backup-config-118719)
and [configuration backup documentation](https://docs.fortinet.com/document/fortigate/7.4.1/administration-guide/87472/backing-up-and-restoring-configurations-in-multi-vdom-mode).
Authentication, unsupported crypto, routing and deployment holds are unchanged.
The VPN forwarding guard resolves VIP policy consumers using existing scoped
references. A wildcard VIP external interface alone no longer implies VPN
traffic. Export still requires explicit independent source consumers, unique
supported target zones and interfaces, and the existing NAT validation. Actual
VPN consumers, wildcard policies, ambiguous or unavailable target dependencies
remain held. No unresolved NAT rule is promoted to supported. The versioned default resolver contains separately reviewed
FortiOS 7.2.13 and 7.4.6 references.

The candidate slice covers PSK authentication, IKEv1 or IKEv2, AES-CBC
with a single hash or cipher preference list, pure ESP AES-GCM lists, ordered
IKE DH groups, one ESP DH group, exact time lifetimes, and IPv4 subnet, single
IP, exact range and supported static named selectors. FortiOS single-IP
selectors use the explicit start-IP as a /32. Compatible Phase 2 records
share one tunnel. Distinct crypto groups with disjoint remote networks and no
explicit tunnel addressing can produce multiple held target tunnels behind one
IKE gateway. Target unit allocation is provisional; routing and zone changes
are not inferred. Overlapping remote domains or numbered split interfaces
remain blocked. Mixed CBC/GCM lists and non-equivalent proposal combinations
remain blocked. Overlapping selectors are retained only as held candidates.
Unsupported identities, liveness modes, volume lifetimes, certificates, IPv6
and dynamic routing require review.
FQDN peers are retained without DNS resolution and require runtime verification.

Validated crypto profiles can appear in the CLI export. Gateway, tunnel,
interface and dependent forwarding commands remain held while secure
authentication and target checks are outstanding. The workspace shows the
  non-secret candidate details and completion actions. The JSON report includes
a NOT_DEPLOYABLE review-only CLI snippet for each validated held tunnel;
it uses disabled gateway/tunnel settings and omits credentials, routing and
policy commands. The regular CLI, commands export and deployment state remain
unchanged. Repeated parent-level VPN findings are consolidated in the workspace
with exact affected source references in the report's vpn_findings.
Existing-device VPN name
  collisions cannot be checked offline. Check the target names before applying
  any exported profile. Configure the credential
securely on the destination and verify identity, routing, policy and negotiated
transforms before enabling forwarding. Device acceptance and interoperability
remain unverified.

## Semantic and safety notes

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
