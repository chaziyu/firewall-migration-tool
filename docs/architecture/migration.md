# Migration Pipeline Overview

1. **Source Analysis**: `Vendor Source -> Parser / Adapter -> Immutable VendorConfig -> Relationships / Transforms -> DerivedViews -> Validation`.
2. **Design Preparation (`application/migration/design.py`)**: Enforces complete source collection when required and computes pair-specific requirements, candidate decisions, and deterministic draft digests.
3. **Review & Recommendations (`application/migration/review.py`, `recommendations.py`)**: Exposes unresolved interface/zone/setting decisions and backend-authoritative suggested defaults.
4. **Approval & Integrity (`application/migration/approval.py`, `artifact_integrity.py`)**: Records approved decision sets bound to source, target, evidence, and SHA-256 structural envelopes (`verify_envelope`, `verify_artifact_payload`).
5. **Artifact Execution (`application/migration/artifacts.py`, `execution.py`)**: Renders pair-specific offline configurations (`.set`, `.conf`, `.cfg`, `.json`, `.clish`, `.sh`) and `.zip` bundles without mutating source `VendorConfig` or introducing a vendor-neutral intermediate representation.

## Unified workspace review and export

- The backend pair registry determines which locally implemented adapters are exposed; unsupported sources remain inspectable.
- Proposed mappings are incorporated into the actual prepared draft before approval. Changing mapping inputs invalidates that review; validating changes does not generate artifacts. The engineer must explicitly approve the prepared candidate, including when no mapping fields are required.
- Native target upload is exposed across all registered pairs with local adapters. The ten specialized evidence contracts explicitly require context/version/mode and user-declared complete families where applicable; completeness is never inferred from upload. Management/FMC comparisons require native JSON and explicit Management server/domain or FMC domain UUID. Pair-owned validation is authoritative.
- Included item counts distinguish reused items; partial artifacts carry a filename suffix. Manual items preserve blocking reasons and dependencies where supplied by the planner, and the UI can export an actionable CSV. Candidate generation is not device validation or deployment.
- Selective category approval uses signed pair-specific selection/dependency closure for twelve pairs. Legacy ASA → FortiGate/PAN-OS retain full-candidate exports. Selective output is always labeled partial and not a complete firewall replacement. Mapping proposal JSON imports only current interface/zone-related fields, never credentials, snapshots or approvals; imports require fresh preparation. The separate review sidecar ZIP includes manifest, HTML report, manual tasks, reusable mappings and activation guidance while preserving vendor-native signed bundles byte-for-byte. Device validation remains manual.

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

### C4 — native groups and bounded SRX source NAT

- FortiGate → Check Point: native IPv4 address and transport service groups are created with member UID response bindings. Nested static memberships are flattened into verified native leaf objects; cycles, excluded/dynamic groups, unresolved members and existing name collisions remain blocked. Group reuse is not assumed.
- PAN-OS → Juniper SRX: explicit local IPv4 source NAT and no-NAT are limited to single mapped zone pairs, unrestricted services, explicit prefix objects and interface PAT where the translated IPv4 address equals the sole egress interface address. Ordered dependencies preserve the preceding rule; unsupported active NAT blocks the entire NAT set and dependent policies. Existing populated NAT/policy/routing contexts remain blocked. DNAT, pool PAT, combined translation, service-specific translation and live validation are deferred.

### C4 — bounded ASA, Check Point and FMC source NAT

- PAN-OS → ASA: source PAT uses Section 1 manual NAT for one named IPv4 prefix per source and destination, single mapped ingress/egress interfaces, explicit translated interface IP and proven destination egress. The full traffic unit includes NAT; untranslated-only rulebases require no NAT commands. Mixed exemptions and PAT remain manual until reverse-flow equivalence is proven.
- PAN-OS → Check Point: a new package can include one explicit zone-unrestricted fixed-host Hide NAT rule, bound to one explicit gateway and native address objects. Existing placement, multiple NAT rules, zone-constrained NAT, DNAT and interface PAT remain manual. Verify automatic NAT interactions, proxy ARP and return routing on the target.
- PAN-OS → FMC: a new NAT policy can include one explicit interface PAT rule with source/egress zone and object response bindings. Device assignment, exact interface addresses and forwarding must be checked manually. Existing policy insertion, multiple NAT rules and combined translation remain blocked.
- All exports remain offline candidates; no device assignment, publish/install or deployment is added.

### C4.5 — routed single-host source NAT for SRX

PAN-OS → SRX supports an explicit named /32 dynamic-IP-and-port translation pool only after an engineer confirms exclusive ownership and upstream return routing. The pool must be outside all mapped connected networks; on-link pools need manual proxy ARP review. The native pool declaration is emitted with its rule, not as an independently selected operation. Unknown NAT order or unsupported active NAT remains blocked. The frontend default is the root standalone context. No DNAT, pool ranges or device validation is added.

PAN-OS → Check Point additionally supports multiple ordered fixed-host Hide NAT rules in the new-package subset. The first rule uses position 1 and each following rule is positioned below the preceding returned rule UID. Unknown or duplicate source order and any unsupported active rule block the ordered NAT export. Existing-package insertion remains blocked; automatic NAT, gateway ownership and device acceptance still require manual review.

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
