# Engineer Excel workbooks

FortiGate and PAN-OS exports use the same streaming workbook writer and retain their native source schemas. FAST omits command/XML-level traceability worksheets and empty native tables; FULL retains source inventory and extraction coverage. Neither profile guarantees complete extraction.

## Navigation and review

The Summary groups inventory links by engineering domain. Review Required links to the affected native worksheet, using the exact row only when the scoped identifier is unique; otherwise it links to the sheet header. Review Summary groups validation records and links to the first detail. Advanced columns remain in both profiles but may be hidden by default.

VPN Overview, Security Findings, Policy Hygiene, Public Exposure and Object Hygiene reuse the vendor security audit and VPN inspector. VPN health and exposure refer to configuration observations, not current tunnel state or externally verified reachability. Unused-object observations are best effort and never authorize deletion.

Address Analysis uses the existing static address duplicate and overlap engines, within source scope. Unsupported or dynamic definitions are excluded from interval analysis. Exact supported pair counts are reported, with at most 200 detailed pairs for each overlap relationship; duplicate groups remain complete. The dedicated object-analysis workflow remains available for focused investigation.

FortiGate Central SNAT is exported independently of policy-derived NAT, with explicit source order, VDOM, settings and existing derived review reasons. PAN-OS NAT retains source order and rulebase position; effective order is explicitly undetermined when not established by the analysis pipeline. It must not be inferred from security-rule order.

## Verification

Run the reporting and vendor Excel suites, including `tests/reporting/test_engineer_excel.py`, using the local testing procedure. Compare FAST/FULL data parity and native/Python serialization, inspect the output in Excel, and benchmark representative large configurations before release.
