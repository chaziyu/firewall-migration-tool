# Engineer Excel workbooks

All six vendor exports use the same streaming workbook writer and retain their native source schemas. FAST omits command/XML-level traceability worksheets and empty native tables; FULL retains source inventory and extraction coverage where available. Collection Coverage and Derived Coverage remain separate from extraction; these essential evidence sheets are retained in FAST. Juniper and ASA keep separate Migration Review sheets for additional extraction and derived evidence; validator findings are not repeated there. Neither profile guarantees complete extraction.

## Navigation and review

The Summary and worksheet tabs group inventory by engineering domain. Config Findings, Source Inventory and Unsupported Source use common titles. Scope-specific fields and native source evidence are retained. Native inventory names are retained where changing them would obscure differences between rule families, applications, and device versus management objects. FortiGate and PAN-OS Config Findings link to the affected native worksheet, using the exact row only when its scoped identifier is unique (PAN-OS requires exact source record identity); otherwise it links to the sheet header. FULL also links to the source inventory, with a record-level PAN-OS link when available; FAST explicitly notes that this appendix is omitted. All vendors provide Review Summary grouping of configuration findings and links to the first detail. Advanced columns remain in both profiles but may be hidden by default.

VPN Overview, Security Findings, Policy Hygiene, Public Exposure and Object Hygiene reuse the vendor security audit and VPN inspector. VPN health and exposure refer to configuration observations, not current tunnel state or externally verified reachability. Unused-object observations are best effort and never authorize deletion.

Address Analysis retains scoped duplicate candidates and static-definition coverage in the normal workbook. Configuration-wide overlap pair expansion is retired; related address ranges are inspected on demand for the selected object. Equivalent ranges are informational candidates, not proof of policy conflict or safe deletion.

FortiGate Central SNAT is exported independently of policy-derived NAT, with explicit source order, VDOM, settings and existing derived review reasons. PAN-OS NAT retains source order and rulebase position. The independent NAT ordering view uses the existing explicit Panorama scope hierarchy and excludes security-only default rules. The result is configured scope order, not a runtime match or proof of applied policy. Missing/ambiguous assignments, hierarchy issues, incomplete extraction or unmodeled target restrictions leave effective order undetermined. See Palo Alto's [device group rule hierarchy](https://docs.paloaltonetworks.com/panorama/getting-started/panorama-overview/centrally-manage-firewall-configuration-and-updates-with-panorama/device-groups) and [NAT policy rules](https://docs.paloaltonetworks.com/ngfw/networking/nat/nat-policy-rules).

## Verification

Run the reporting and vendor Excel suites, including `tests/reporting/test_engineer_excel.py`, using the local testing procedure. Compare FAST/FULL data parity and serialization via `python -m scripts.benchmarks.reporting_parity --output <temporary-json>` (covering all six vendors including FortiGate). Native/WASM `_fast_xlsx_native` batch serialization is mandatory across Desktop, Local, LAN, and Static Web. Benchmark representative large configurations with `python -m scripts.benchmarks.benchmark_excel_exports`, checking `excel_rows_native_active` and `native_runtime` to confirm actual native extension activation.


PAN-OS native worksheets prioritize configured management access, routing context, administrator/local authentication account distinctions, explicit MFA configuration and scoped identity-reference evidence. MFA Configuration describes the PAN-OS profile only; external provider enforcement and local administrator MFA remain unverified unless evidence is available. Management access is resolved through the same conservative scope-aware projection as Read Config, not live reachability. Rule Origin separates configured/default rules without changing order; Translation Summary describes configured source/destination translation branches, not runtime NAT. FAST and FULL use the same native row builders and column schemas. Existing fields remain available, with secondary columns hidden rather than removed.

Policy and NAT unresolved-reference columns use existing scoped resolution results. Routing retains native next-hop type and value (including next virtual/logical router and discard), and shows existing reference evidence. GlobalProtect, SSL/TLS and certificate worksheets expose direct relationship evidence where the reference resolver supports it. Unresolved references are not guessed or repaired. MFA exports expose only the configured switch and server profile name, not arbitrary MFA configuration payloads.

Config Findings CSV uses the shared filtered-row export, preserves full sanitized structured values, and includes source-specific evidence fields. Workbook filenames use the source name, vendor and FAST/FULL profile; CSV filenames use the source name, vendor and subsection.


### Worksheet labels

Use the report subsection's descriptive name, qualifying short labels where a standalone worksheet needs context. Preserve vendor-specific semantics and separate evidence sheets. Shared worksheet ordering and colors are maintained in `engineer_excel.py`. When renaming a worksheet, update its schema, row registry, summary and source links, and FAST/FULL tests together. Titles must be unique, at most 31 characters and contain no Excel-invalid title characters.
