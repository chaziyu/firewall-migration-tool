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

### B — Legacy and modern address books: PARTIAL

- Added typed `RESOLVED`, `UNRESOLVED`, `AMBIGUOUS`, `UNVERIFIED`, and `VERSION_UNSUPPORTED` outcome handling, retained candidate paths and reasons, surfaced status in validation/Web/Excel, and rejected duplicate modern book attachments as ambiguous.
- Historical zone-local definitions remain candidates marked `UNVERIFIED`; they are not allowed to produce decisive policy/NAT resolution without source-release evidence. A Juniper Space management guide is not sufficient to certify all device releases.
- No customer unresolved-reference CSV or source was available.

### C — Predefined application catalog: PARTIAL

- Added evidence-backed identity-only names for `junos-ms-sql`, `junos-netbios-session`, `junos-smb-session`, and `junos-sqlnet-v2`. Each identity keeps protocol/port/ALG semantics unknown.
- `junos-tcp-any` is retained as an IDP/service identity only, not a policy application. `junos-rdp`, `junos-dhcp-client`, and `junos-mail` remain unresolved. Exact case/name matching is enforced.
- No device `junos-defaults` import or complete version/platform catalog is implemented. Application identity alone does not enable packet matching.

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

- Existing Juniper Where Used remains context-scoped and supports addresses/application sets, membership expansion, reference sites, IPv4 ranges and IPv6 prefixes with cycle-safe scope isolation.
- The full reverse/transitive graph across VPN, DHCP, interfaces, routing, profiles, filters and HA is not complete. No separate graph implementation was introduced.

### H — VPN and advanced security: PARTIAL

- Existing Juniper source models, Web/Excel reporting and secret redaction remain. Existing secret-leak tests passed in the focused run.
- No new license, certificate-chain, feed, IDP-signature or operational validation was claimed. Those data may be external to a text configuration.

### I — Config Diff, Security Audit and PM Checklist: PARTIAL

- Added Juniper typed-model Config Diff through API and Web Report. It compares typed configuration state, preserves model fields, caps displayed rows at 2,000, and warns that unmodeled commands are excluded. The UI uses a Junos-specific title and limitation text. API tests cover modifications and PSK redaction.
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
- Coverage outputs were regenerated from the expanded 18-command synthetic fixture: 17 typed, 1 source-only, 1 inherited effective statement, 0 unresolved and 0 parse errors.

## Change log

- 2026-12-13: Continued on the existing phase branch without resetting or overwriting prior changes. Extended address-reference outcomes and application identity evidence.
- 2026-12-13: Added Juniper configured-route candidates, typed Config Diff, API regressions, UI-only route evidence presentation, and regenerated smoke coverage output.
- 2026-12-13: Built and verified all native extensions, added native/Python Junos report parity coverage, retained inactive route state in lookup, expanded coverage input with static routing and source NAT, and updated Config Diff UI semantics.
