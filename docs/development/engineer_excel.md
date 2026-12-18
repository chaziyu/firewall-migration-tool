# Engineer Excel workbooks

FortiGate and PAN-OS exports use the same streaming workbook writer and retain their native source schemas. FAST omits command/XML-level traceability worksheets and empty native tables; FULL retains source inventory and extraction coverage. Neither profile guarantees complete extraction.

## Navigation and review

The Summary groups inventory links by engineering domain. Review Required links to the affected native worksheet, using the exact row only when its scoped identifier is unique (PAN-OS requires exact source record identity); otherwise it links to the sheet header. FULL also links to the source inventory, with a record-level PAN-OS link when available; FAST explicitly notes that this appendix is omitted. Review Summary groups validation records and links to the first detail. Advanced columns remain in both profiles but may be hidden by default.

VPN Overview, Security Findings, Policy Hygiene, Public Exposure and Object Hygiene reuse the vendor security audit and VPN inspector. VPN health and exposure refer to configuration observations, not current tunnel state or externally verified reachability. Unused-object observations are best effort and never authorize deletion.

Address Analysis uses the existing static address duplicate and overlap engines, within source scope. Unsupported or dynamic definitions are excluded from interval analysis. Exact supported pair counts are reported, with at most 200 detailed pairs for each overlap relationship; duplicate groups remain complete. The dedicated object-analysis workflow remains available for focused investigation.

FortiGate Central SNAT is exported independently of policy-derived NAT, with explicit source order, VDOM, settings and existing derived review reasons. PAN-OS NAT retains source order and rulebase position. The independent NAT ordering view uses the existing explicit Panorama scope hierarchy and excludes security-only default rules. The result is configured scope order, not a runtime match or proof of applied policy. Missing/ambiguous assignments, hierarchy issues, incomplete extraction or unmodeled target restrictions leave effective order undetermined. See Palo Alto's [device group rule hierarchy](https://docs.paloaltonetworks.com/panorama/getting-started/panorama-overview/centrally-manage-firewall-configuration-and-updates-with-panorama/device-groups) and [NAT policy rules](https://docs.paloaltonetworks.com/ngfw/networking/nat/nat-policy-rules).

## Verification

Run the reporting and vendor Excel suites, including `tests/reporting/test_engineer_excel.py`, using the local testing procedure. Compare FAST/FULL data parity and native/Python serialization, inspect the output in Excel, and benchmark representative large configurations before release.


PAN-OS native worksheets prioritize configured management access, routing context, administrator/local authentication account distinctions, explicit MFA configuration and scoped identity-reference evidence. MFA Configuration describes the PAN-OS profile only; external provider enforcement and local administrator MFA remain unverified unless evidence is available. Management access is resolved through the same conservative scope-aware projection as Read Config, not live reachability. Rule Origin separates configured/default rules without changing order; Translation Summary describes configured source/destination translation branches, not runtime NAT. FAST and FULL use the same native row builders and column schemas. Existing fields remain available, with secondary columns hidden rather than removed.

Policy and NAT unresolved-reference columns use existing scoped resolution results. Routing retains native next-hop type and value (including next virtual/logical router and discard), and shows existing reference evidence. GlobalProtect, SSL/TLS and certificate worksheets expose direct relationship evidence where the reference resolver supports it. Unresolved references are not guessed or repaired. MFA exports expose only the configured switch and server profile name, not arbitrary MFA configuration payloads.
