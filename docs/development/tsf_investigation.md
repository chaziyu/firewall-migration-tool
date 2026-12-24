# TSF investigation workspace

The workspace retains panel state and up to 200 evidence excerpts for the active session only. Source jumps can return to the originating control. Closing or replacing the session discards the workspace.

Event Search groups recognized CLI tables into logical records. Generic Smart Search remains line-oriented. Event Search accepts keywords, a severity selection, or local time bounds. Search batches use the event search byte and result limits. Diagnostic analysis uses its separate 32 MiB, 500,000-line and 50,000-event limits. Continue a partial scan to inspect the next batch. Counts describe the current batch.

GlobalProtect recognizes the combined Source User column and the separate host, public address, authentication and error header line. Ambiguous column boundaries remain unknown. Related observations use matching identifiers within five minutes and do not establish a session. Confirmed grouping still requires an explicit gateway and session ID. Configuration reports retain safe operation labels, flag unsupported operations and omit arguments. Paths appear only when the source supplies a path column.

Continuation tokens are bound to the session and filters. Checkpoints are created only while reading recognized logs and retain the minimum and maximum observed timestamps for each block. They do not assume chronological source ordering. Session closure releases the index. Standalone uploads retain their existing bounded behavior.

Source clocks have no inferred timezone. Unverified clocks remain separate from timed observations, including in bounded investigation searches. Recognized process logs retain their reported local time and offset. Cross-source ordering remains provisional. Masking is best effort and exported evidence requires review.

Scenario and timeline scans share bounded, resumable batches. Timeline allocation is interleaved across categories and sources. Each source has a separate allowance for uncertain clocks. Continue a batch or select an individual source to inspect further. Cancellation stops further requests after the current bounded server request. Counts describe the current batch, and incomplete sources remain visible. Checkpoints use observed timestamp ranges without assuming source order.

## Embedded configurations and comparison

Running Configuration lists indexed `running-config.xml` candidates with a verified config root. Merge snapshots are listed as excluded. Select a candidate explicitly to open the standard Palo Alto Read Config report. Return to the TSF Explorer to retain the original archive session. Embedded previews are not saved to the workspace.

Select a second authorized archive and its running configuration to compare. The temporary session is released when closed or when leaving the panel. Comparisons cover selected typed security and NAT rules, address and service objects, interfaces, routing and VPN fields. Duplicate identities remain ambiguous. Unmodeled fields, credentials and runtime state are excluded. Results are limited to 5,000 changes.

Device identity uses archived serial evidence from recognized system-info sources. Multiple eligible configurations, conflicting serials, incomplete scans or absent serials leave identity unverified. Matching serials identify the same archived device without establishing chronology. The catalog displays up to 1,000 candidates and merge snapshots each.

## Network investigation

Health Check offers route, VPN and HA investigations. Snapshot rows open a scoped investigation. Route lookup scans recognized captured tables beyond the displayed row limit and lists matching prefixes by length. Virtual router, capture, command and source line remain visible. Results do not establish live forwarding or route eligibility. IPv6 is accepted only in a recognized table layout.

VPN associations use explicit identifiers in the same source file. A VPN flow name can match an IPsec tunnel name. A peer discrepancy is shown separately when a stronger identifier matches. A peer alone remains a candidate and does not establish a tunnel association. Repeated identifiers and different captures remain candidates for review. HA history shows recognized local and peer fields independently and preserves state descriptions separately. Missing peer or SA evidence remains unknown. IKE and HA event actions open the existing bounded Event Search across archive files.

Network scans inspect up to 100 named techsupport files, 20 MiB per file and 64 MiB total. Oversized lines and skipped files are disclosed. Results are capped at 500 observations. The command names follow the [PAN-OS 11.1 CLI hierarchy](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-11-1-cli-ops-command-hierarchy) and [VPN troubleshooting guide](https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/troubleshooting/troubleshooting-site-to-site-vpn-issues-using-cli). Command availability does not establish every output layout.

Overview loads the source catalog and health assessment independently. The catalog distinguishes standalone files from named commands found in bounded techsupport captures. A captured command does not establish that its output is fully supported. The catalog supplies troubleshooting shortcuts, including the routed.log path. Check log coverage scans the recognized CLI log tables in resumable batches and reports observed local ranges. Partial and unsupported sources remain visible. Previously verified checkpoint blocks can be reused.

Command and field references include the [PAN-OS 11.2 CLI operations hierarchy](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-11-2-cli-ops-command-hierarchy), [VPN troubleshooting guide](https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/troubleshooting/troubleshooting-site-to-site-vpn-issues-using-cli) and [HA command reference](https://docs.paloaltonetworks.com/pan-os/u-v/pan-os-device-telemetry-metrics-reference/device-health-and-performance/metric-dt-dhp-61). Command availability does not establish every output layout.

Incident Timeline scans selected catalog sources within bounded per-source and total budgets. Source coverage and display limits are reported. Equal observed messages can be grouped and opened at their original lines. Source-local timestamps are ordered provisionally. Unverified clocks and unknown timestamps appear separately. The 5, 15 and 30 minute actions use source wall time and do not establish causality.

GlobalProtect and Configuration Changes scan their respective CLI log tables on request. Filters use explicit columns. GlobalProtect groups repeated observations only when the source file, user, explicit gateway and session ID agree. Missing identifiers remain separate. Failure counts by event and gateway describe explicit failure statuses in the scanned observations. Configuration views omit command arguments and before/after values. The preceding-changes action opens the 30-minute window ending at the selected observation. Unknown times remain in a separate section. Review the timeline for nearby authentication and system observations without assuming a causal relationship.

The field interpretation follows the [PAN-OS 11.1 log help](https://docs.paloaltonetworks.com/ngfw/help/11-1/monitor/monitor-logs/log-types), [GlobalProtect field reference](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/globalprotect-log-fields) and [Config field reference](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/config-log-fields). The vendor redirects the field references to its current documentation. Syslog field definitions do not establish CLI table layout. Only recognized table headers supply fields.

## Synthetic browser check

From `src/frontend`, run `node tests/browser/tsfWorkflow.mjs` with `TSF_EDGE_PATH` set to the Edge executable. The script requires `playwright-core`. Set `TSF_PLAYWRIGHT_MODULE` to its installed `index.mjs` path when it is installed outside the frontend. The check starts a loopback Vite server with synthetic API responses and exercises navigation, focus, session reset, evidence, timeline and scenario views.

## TAC investigation reports

For a full application check, build the frontend and run `node tests/browser/tsfLiveWorkflow.mjs` from `src/frontend` with the same Edge and Playwright settings. It starts an isolated loopback Flask server, uploads synthetic archives, tests session ownership and cleanup, opens Read Config, compares configurations and inspects downloaded report files. Set `TSF_PYTHON` to the project Python executable if it is not at `.venv/Scripts/python.exe`.

The evidence bundle exports text, Excel, Word and PDF. Enter the incident assessment, source-local period, findings and verification steps. The server re-reads selected file and line ranges from the authorized session. Reported patterns are observations and do not establish a cause.

Reports include archived device and file information, a provisional timeline, evidence references and coverage limitations. Serial numbers are masked. Credential-bearing lines and recognized credential blocks are suppressed. Network addresses and user identifiers can remain. Review every report before sharing.

Preflight verifies selected evidence before export. Each request is limited to 64 MiB per file, 256 MiB total and 2,000,000 lines. Session-owned checkpoints retain the credential masking state and allow continuation up to 1 GiB per file. Preflight reports verified, partial, unavailable and pending selections. Export requires completed preflight. Each excerpt is limited to 20 lines and 12,000 characters, with 512,000 characters across the report. The report does not imply that the entire archive was scanned.

Diagnostic exports can contain findings, filtered structured events, grouped observations or an investigation timeline. Selected evidence is exported from the evidence basket. Structured reports retain source references and source times where available. Diagnostic reports include at most 2,000 rows and disclose omissions.

Run `python -m scripts.benchmarks.benchmark_tsf_investigation --mib 32 128` from the repository root with the project environment. The benchmark generates temporary synthetic archives, measures extraction, verification and rendering, samples process memory and checks session cleanup.

On Windows, set `TSF_WEBVIEW2_HOST=1` when running the browser workflow to use an isolated WebView2 WinForms host. The host uses a temporary profile and loopback debugging. The process monitor reports peak working set and checks its owned processes after shutdown. Browser download checks run in Edge. Actual report file contents are checked in the API tests. This host does not validate the packaged desktop launcher.
