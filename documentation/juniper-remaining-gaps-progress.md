# Juniper SRX Remaining Gaps Progress (Phases A–L)

This log continues the earlier [Phases 1–9 progress](juniper-expansion-progress.md). Phase instructions from the supplied plan are treated as scope; all status claims below are based on this checkout and the checks listed here.

## Baseline and safeguards

- Branch: `codex/juniper-srx-phases-1-9`; starting HEAD: `56ed647`; starting tree was clean.
- No customer configuration, unresolved-reference CSV, Juniper device, or Junos VM was supplied. Customer deltas and device operational behavior remain unverified.
- No live appliance, push, merge, or release action was performed.
- RTK is not installed; commands were run directly through `.venv\Scripts\python.exe`, Git, PowerShell, or npm.
- Official evidence is linked in the [source support matrix](juniper-source-support-matrix.md). Current documentation cannot certify every historical release or SRX platform.

## Phase status

### A — Performance regression investigation: PARTIAL

- Compared the 744,448-byte / 19,404-line repeated-hostname workload (`c04f8e917d515b717c65ad3b9fd7fff549b6698af6a46b9d7ee7b4f11fcd6ca5`) with the same direct extraction/preview harness before the remaining-gap edits and at the current code state.
- Before remaining-gap edits (HEAD `56ed647`): analysis median 1,737.43 ms, p95 2,027.44 ms; preview median 483.17 ms, p95 514.46 ms; JSON median 3.05 ms; payload 624,383 bytes; traced peak 88,863,532 bytes.
- After current edits: analysis median 1,908.03 ms, p95 1,994.27 ms; preview median 500.66 ms, p95 630.49 ms; JSON median 3.14 ms; payload 624,383 bytes; traced peak 88,578,996 bytes.
- Median analysis is 9.8% slower and preview 3.6% slower than the immediately preceding checkout; p95 analysis improved 1.6%. This is borderline to the plan's 10% investigation threshold and timing variance is material. The separate legacy-vs-optimized seven-iteration script exceeded the run window and was interrupted; it produced no result.
- An interleaved five-run comparison after compiling the Juniper extension measured native-tokenizer analysis median 2,215 ms / max 2,619 ms and Python-tokenizer median 2,665 ms / max 3,176 ms; preview medians were 573 ms native and 609 ms Python. Run-to-run variation remains high. A separate seven-run native-only pass measured 3,066 ms analysis median / 3,280 ms p95 and 776 ms preview median / 1,048 ms p95. Treat these as host-sensitive measurements, not a speedup claim.
- No optimization was made because no cause was isolated and results vary across runs. Earlier profiles identified extraction, derived views, source accounting and preview projection as hot stages, but cProfile timings were not treated as wall time. The immediate pre/post median remained under 10%, while the benchmark gate remains unresolved due timing variance.
- Added a reproducible scale harness with interleaved legacy/candidate order, separate timing/memory/profile runs, input digests, and deterministic preview digest checks. An isolated three-sample run at 1k/5k/10k/20k showed candidate analysis at +3.3%, -5.5%, -12.7%, and -23.8%; evaluation at +0.6%, -21.5%, -20.2%, and -38.0%; preview at -1.8%, -2.7%, +2.5%, and +2.6%. Candidate peak memory was 0.2–1.7% higher. All preview digests matched. These workload-specific results suggest medium/large-input gains, but 1k and larger previews did not improve. Three samples remain insufficient for a release performance claim. The isolated results are in `juniper-performance-scale-isolated.json`; older contended results remain archived separately. cProfile hot paths do not prove repeated evaluation/provenance caused the original regression, so no further optimization was made.

### B — Legacy and modern address books: PARTIAL

- Added typed `RESOLVED`, `UNRESOLVED`, `AMBIGUOUS`, `UNVERIFIED`, and `VERSION_UNSUPPORTED` outcome handling, retained candidate paths and reasons, surfaced status in validation/Web/Excel, and rejected duplicate modern book attachments as ambiguous.
- Historical zone-local definitions remain candidates marked `UNVERIFIED`; they are not allowed to produce decisive policy/NAT resolution without source-release evidence. A Juniper Space management guide is not sufficient to certify all device releases.
- No customer unresolved-reference CSV or source was available.

### C — Predefined application catalog: PARTIAL

- Added evidence-backed identity-only names for `junos-ms-sql`, `junos-netbios-session`, `junos-smb-session`, and `junos-sqlnet-v2`. Each identity keeps protocol/port/ALG semantics unknown.
- `junos-tcp-any` is retained as an IDP/service identity only, not a policy application. `junos-rdp`, `junos-dhcp-client`, and `junos-mail` remain unresolved. Exact case/name matching is enforced.
- Added an optional Python importer for scoped `junos-defaults` application evidence in hierarchical and display-set forms. It records source version/platform only when supplied, source digest/label, completeness assertion, unsupported count, partial semantics and activation directives. It uses existing application models and does not connect catalog identity to packet matching. Device release discovery and catalog compatibility validation remain unsupported.

### D — Implicit objects and validation taxonomy: PARTIAL

- Dependency records retain resolution status, reason, and candidate target paths. Validation counts unresolved, ambiguous, unverified, and version-unsupported results; Web and Excel show status and candidates.
- No broad aliasing was added for routing-instance names, RIB names, or `mgmt_junos`. A statement-by-statement implicit-object registry and complete origin/context/completeness taxonomy remain open.

### E — Coverage corpus and native parity: PARTIAL

- Expanded and regenerated the value-free coverage CSV/JSON from the synthetic `coverage_smoke.set`: 18 original commands, 17 `TYPED`, 1 `SOURCE_ONLY`, 1 inherited effective statement, 0 unresolved references, 0 parse errors. The added statements cover static routing and source NAT. This is not a release or device validation corpus.
- Built all six native extensions; verified all six binary modules loaded from this checkout. Juniper native tokenizer-to-preview parity passed. This does not establish parity for every command or validate device behavior.

### F — Policy, NAT, interface and routing completeness: PARTIAL

- Existing extraction handlers/models/reporting remain in place. The Juniper route query reports matching configured static routes and retains inactive state, while labeling all results as configuration evidence.
- No broad new field extraction was added for protocol routing, NAT restrictions, AE/reth/IRB edge cases, or release-specific fields. Operational routes and peers are never inferred from configured records.

### G — Transitive dependency graph and Where Used: PARTIAL

- Added a shared typed graph with context-scoped identities, known target/candidate paths, forward/reverse indexes, cycle-safe transitive traversal, depth limits and inactive-edge filtering. Where Used now consumes graph edges for supported references. Address → set → policy traversal and actual target identities are regression-tested.
- The full graph across VPN, DHCP, interfaces, routing, profiles, filters and HA remains incomplete; collectors without verified target paths do not create traversable edges.

### H — VPN and advanced security: PARTIAL

- Existing Juniper source models, Web/Excel reporting and secret redaction remain. Existing secret-leak tests passed in the focused run.
- No new license, certificate-chain, feed, IDP-signature or operational validation was claimed. Those data may be external to a text configuration.

### I — Config Diff, Security Audit and PM Checklist: PARTIAL

- Extended Juniper Config Diff to compare typed explicit state, effective object views and sanitized inventory-backed statements, including source-only statements. It excludes provenance/source order from typed semantic comparison and warns about incomplete inventory. Regression tests cover unknown statements, secret redaction and equivalent hierarchical/display-set inputs.
- Juniper Security Audit and PM Checklist have not been enabled. Existing FortiGate/Palo Alto findings and pass/fail assumptions are not reused for Junos.

### J — Junos policy, route and NAT lookup: PARTIAL

- Route lookup is available through Web Report and API for IPv4/IPv6 configured static-route candidates. Results include context, routing instance, preference/metric, next-hop, and inactive state. `winner` remains null; no operational forwarding conclusion is made.
- Junos policy lookup and NAT lookup are not enabled. Junos policy/NAT order, reference resolution, address-book scope and release/platform semantics require independent evaluators and acceptance fixtures.

### K — Evidence-aware Packet Trace: NOT IMPLEMENTED

- The existing Packet Trace UI remains limited to FortiGate and PAN-OS. No Juniper packet verdict or stage simulation is claimed. A Junos-specific evaluator and acceptance corpus are still required; this is an offline implementation gap, not an appliance blocker.

### L — Administration, HA and operational snapshot: PARTIAL

- Existing administration, chassis cluster, DHCP, syslog, SNMP, NTP, RPM and monitoring configuration handlers remain. Configuration values are not treated as health or live state.
- No runtime snapshot evidence was supplied. Juniper-specific operational snapshot ingestion and validation are not complete; no active node, link health, lease state, peer state or forwarding state is fabricated.

## Validation run so far

- Full `.venv\Scripts\python.exe -m pytest -q` with compiled extensions active, after final code changes: **1,657 passed, 1 skipped, 21 subtests passed**.
- Architecture/native-runtime focused suite: **39 passed**. `scripts/build_native_exts.py`: all six extensions built. `scripts/verify_native_runtime.py --install-root src`: **6 binary modules verified**. Juniper native/Python parity: **1 passed**.
- `.venv\Scripts\python.exe -m compileall -q src tests scripts`: **passed**. Full repository Ruff: **passed**.
- Frontend `npm test`: **172 passed**. `npm run lint`: **passed**. `npm run build`: **passed**.
- Coverage outputs were regenerated for both 18-command synthetic display-set and hierarchical fixtures. They are smoke fixtures, not representative release/platform corpora. The focused continuation suite passed **26 tests** after the current edits.
- After this continuation's code changes: full Python suite **1,667 passed, 1 skipped, 21 subtests passed**; compileall passed; Ruff passed; frontend tests **172 passed**, lint passed, build passed; native runtime verified **6** binary modules; Juniper native/report parity plus architecture/native-runtime tests **36 passed**. Focused Juniper/API tests passed **26**. These checks were run before the documentation-only performance result update.
- Coverage audits regenerated for matching 18-command hierarchical and display-set synthetic fixtures. Both are source-accounting checks, not representative customer/release coverage corpora. See the paired coverage CSV/JSON artifacts.

## Change log

- 2026-12-13: Continued on the existing phase branch without resetting or overwriting prior changes. Extended address-reference outcomes and application identity evidence.
- 2026-12-13: Added Juniper configured-route candidates, typed Config Diff, API regressions, UI-only route evidence presentation, and regenerated smoke coverage output.
- 2026-12-13: Built and verified all native extensions, added native/Python Junos report parity coverage, retained inactive route state in lookup, expanded coverage input with static routing and source NAT, and updated Config Diff UI semantics.
- 2026-12-13: Added optional evidence-preserving `junos-defaults` import, typed scoped dependency graph with target identities, expanded typed/effective/source Config Diff, and hierarchical/display-set fixture parity. Focused Juniper and API regressions: 26 passed.
