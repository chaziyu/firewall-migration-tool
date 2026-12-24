"""Cisco ASA Preventive Maintenance (PM) & Pre-Migration readiness evaluator."""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.maintenance.contracts import PM_LEGEND, PMChecklistRow
from fwmigrate.analysis.maintenance.lifecycle import evaluate_cisco_asa_lifecycle
from fwmigrate.analysis.maintenance.shared import make_pm_row, summarize_pm_rows
from .derived import ASADerivedViews
from .model.source import CiscoASAConfig
from .security_audit import find_asa_exposure, run_asa_quick_audit
from .vpn_inspector import build_cisco_asa_vpn_inspector


def evaluate_cisco_asa_pm_checklist(
    config: CiscoASAConfig,
    derived: ASADerivedViews,
) -> dict[str, Any]:
    """Evaluate Cisco ASA running-config Preventive Maintenance & Pre-Migration readiness checklist."""
    sys_settings = getattr(config, "system_settings", None)
    hostname = config.hostname or getattr(sys_settings, "hostname", None) or "cisco-asa"
    version = config.version or "Unknown"
    tz_name = getattr(sys_settings, "timezone_name", None) or "Not configured"
    rows: list[PMChecklistRow] = []

    # 1.1 Hardware & OS Lifecycle
    lc = evaluate_cisco_asa_lifecycle(config)
    lc_status = str(lc.get("status") or "Unknown")
    lc_tone = str(lc.get("tone") or "info").lower()
    pm_lc_status = (
        "Fail" if lc_tone == "danger" else "Warn" if lc_tone == "warn" else "Pass" if lc_tone == "success" else "Info"
    )
    rows.append(
        make_pm_row(
            "1.1",
            "Platform & Lifecycle",
            "Hardware & OS Lifecycle",
            pm_lc_status,
            f"ASA {version} · Status: {lc_status}. {lc.get('summary') or ''}".strip(),
            str(lc.get("guidance") or "Verify Cisco ASA software and hardware EOS/EOL milestones before migration."),
        )
    )

    # 1.2 Multi-Context Mode
    contexts = list(getattr(config, "contexts", ()) or ())
    multi_ctx_sys = getattr(config, "multi_context_system", None)
    if contexts or multi_ctx_sys is not None:
        ctx_names = ", ".join(c.name for c in contexts[:6]) if contexts else "System/Multi-Context"
        rows.append(
            make_pm_row(
                "1.2",
                "Architecture",
                "Multi-Context Mode",
                "Warn",
                f"Multi-context mode detected ({len(contexts)} context(s): {ctx_names}).",
                "Plan per-context target VDOM/VSYS mapping and verify shared interface/VLAN allocations.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "1.2",
                "Architecture",
                "Multi-Context Mode",
                "Pass",
                "Single-context (routed/transparent) ASA configuration.",
                "No multi-context splitting required.",
            )
        )

    # 1.3 High Availability / Failover
    fo_cfg = getattr(config, "failover_config", None)
    fo_settings = list(getattr(config, "failover_settings", ()) or ())
    if fo_cfg is not None or fo_settings:
        rows.append(
            make_pm_row(
                "1.3",
                "High Availability",
                "Failover Configuration",
                "Pass",
                f"Failover configured ({len(fo_settings)} failover directive(s)).",
                "Verify active/standby peer state and stateful link parity on target HA cluster.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "1.3",
                "High Availability",
                "Failover Configuration",
                "Info",
                "No failover configuration detected (standalone appliance).",
                "Confirm whether target deployment requires HA active/passive pairing.",
            )
        )

    # 2.1 Public Management Exposure
    exposure = find_asa_exposure(config, derived)
    unrestricted_exp = [e for e in exposure if e.get("severity") == "High" or not e.get("restricted", True)]
    if unrestricted_exp:
        targets = ", ".join(f"{e.get('interface')} ({e.get('protocols')})" for e in unrestricted_exp[:4])
        rows.append(
            make_pm_row(
                "2.1",
                "Attack Surface",
                "Public Management Exposure",
                "Fail",
                f"{len(unrestricted_exp)} unrestricted public management interface(s): {targets}.",
                "Restrict SSH/HTTPS/ASDM management to trusted bastion/jump-host CIDRs immediately.",
            )
        )
    elif exposure:
        rows.append(
            make_pm_row(
                "2.1",
                "Attack Surface",
                "Public Management Exposure",
                "Warn",
                f"{len(exposure)} public interface(s) have restricted management access rules.",
                "Verify source IP allowlists and disable management on external interfaces if not required.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "2.1",
                "Attack Surface",
                "Public Management Exposure",
                "Pass",
                "No public management-plane exposure detected.",
                "Maintain out-of-band or VPN-only management access.",
            )
        )

    # 2.2 Security Posture (Cleartext mgmt, SNMP, weak creds, quick audit)
    quick_audit = run_asa_quick_audit(config, derived)
    qa_findings = list(quick_audit.get("findings") or [])
    high_qa = [f for f in qa_findings if str(f.get("severity", "")).lower() == "high"]
    med_qa = [f for f in qa_findings if str(f.get("severity", "")).lower() == "medium"]
    if high_qa:
        names = ", ".join(str(f.get("title") or "") for f in high_qa[:4])
        rows.append(
            make_pm_row(
                "2.2",
                "Security Posture",
                "Management & Protocol Hardening",
                "Fail",
                f"{len(high_qa)} high-severity finding(s): {names}.",
                "Remediate high-severity findings (Telnet/HTTP, unrestricted rules, weak auth) before cutover.",
            )
        )
    elif med_qa:
        names = ", ".join(str(f.get("title") or "") for f in med_qa[:4])
        rows.append(
            make_pm_row(
                "2.2",
                "Security Posture",
                "Management & Protocol Hardening",
                "Warn",
                f"{len(med_qa)} medium-severity finding(s): {names}.",
                "Review medium-severity hardening controls prior to migration cutover.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "2.2",
                "Security Posture",
                "Management & Protocol Hardening",
                "Pass",
                "Security quick-audit checks passed with zero high/medium findings.",
                "Preserve hardened management and policy settings on target platform.",
            )
        )

    # 2.3 Weak VPN Cryptography
    tunnels = build_cisco_asa_vpn_inspector(config, derived) or []
    weak_tunnels = [
        t
        for t in tunnels
        if any(
            "weak" in str(m.get("category", "")).lower() or "weak" in str(m.get("message", "")).lower()
            for m in (t.get("misconfigurations") or [])
        )
    ]
    if weak_tunnels:
        t_names = ", ".join(str(t.get("name") or "") for t in weak_tunnels[:4])
        rows.append(
            make_pm_row(
                "2.3",
                "VPN Cryptography",
                "IKE / IPsec Cipher Strength",
                "Warn",
                f"{len(weak_tunnels)} of {len(tunnels)} tunnel(s) use legacy/weak crypto (DES/3DES/MD5/SHA1/DH1-5): {t_names}.",
                "Upgrade IKEv2/IPsec proposals to AES-GCM or AES-256 + SHA-256 + DH14+ during migration.",
            )
        )
    elif tunnels:
        rows.append(
            make_pm_row(
                "2.3",
                "VPN Cryptography",
                "IKE / IPsec Cipher Strength",
                "Pass",
                f"All {len(tunnels)} site-to-site VPN tunnel(s) use strong cryptographic suites.",
                "Replicate IKE/IPsec parameters on target firewall.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "2.3",
                "VPN Cryptography",
                "IKE / IPsec Cipher Strength",
                "Info",
                "No site-to-site crypto-map or VTI tunnels configured.",
                "No site-to-site VPN migration required.",
            )
        )

    # 3.1 Name Aliases (`name` commands)
    aliases = list(getattr(config, "name_aliases", ()) or ())
    if aliases:
        rows.append(
            make_pm_row(
                "3.1",
                "Migration Hygiene",
                "Legacy `name` Aliases",
                "Warn",
                f"{len(aliases)} `name <ip> <alias>` command(s) found.",
                "Verify all `name` aliases resolve cleanly to explicit address objects in target config.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "3.1",
                "Migration Hygiene",
                "Legacy `name` Aliases",
                "Pass",
                "No legacy `name` aliases configured.",
                "No alias expansion needed.",
            )
        )

    # 3.2 NAT Ordering & Inline NAT
    nat_rules = list(derived.nat.rules)
    nat_issues = [r for r in nat_rules if r.ordering_status != "determined" or r.issues]
    if nat_issues or derived.nat.issues:
        rows.append(
            make_pm_row(
                "3.2",
                "NAT Readiness",
                "NAT Ordering & Inline Object NAT",
                "Warn",
                f"{len(nat_issues)} NAT rule(s) have indeterminable order or issues ({len(derived.nat.issues)} global NAT issue(s)).",
                "Manually verify Section 1 (Manual), Section 2 (Object), and Section 3 (After-Auto) NAT precedence.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "3.2",
                "NAT Readiness",
                "NAT Ordering & Inline Object NAT",
                "Pass",
                f"All {len(nat_rules)} NAT rule(s) have deterministic ordering.",
                "Validate translated pools and VIPs during cutover.",
            )
        )

    # 3.3 Unresolved References & Transform Issues
    rel_issues = list(derived.relationship_issues)
    tx_issues = list(derived.transform_issues)
    if rel_issues or tx_issues:
        rows.append(
            make_pm_row(
                "3.3",
                "Integrity",
                "Unresolved References & Transforms",
                "Warn",
                f"{len(rel_issues)} relationship issue(s) and {len(tx_issues)} transform issue(s) detected.",
                "Inspect Validation & Relationships tabs to resolve dangling objects, groups, or ACL bindings.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "3.3",
                "Integrity",
                "Unresolved References & Transforms",
                "Pass",
                "Zero unresolved references or transform issues.",
                "Configuration referential integrity is clean.",
            )
        )

    # 3.4 SOURCE_ONLY / Unsupported Commands & Parse Errors
    unsup = list(getattr(config, "unsupported_commands", ()) or ())
    perrs = list(getattr(config, "parse_errors", ()) or ())
    if unsup or perrs:
        rows.append(
            make_pm_row(
                "3.4",
                "Migration Scope",
                "SOURCE_ONLY & Unsupported Features",
                "Warn",
                f"{len(unsup)} unsupported/SOURCE_ONLY command(s) and {len(perrs)} parse error(s) recorded.",
                "Review unsupported CLI stanzas (e.g., MPF, WCCP, DAP, dynamic routing) for manual target equivalents.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "3.4",
                "Migration Scope",
                "SOURCE_ONLY & Unsupported Features",
                "Pass",
                "All parsed ASA directives are modeled with zero parse errors.",
                "Proceed with standard migration validation.",
            )
        )

    # 4.1 NTP & Timezone
    ntps = [n for n in (getattr(config, "ntp_servers", ()) or ()) if not getattr(n, "negated", False)]
    if ntps:
        rows.append(
            make_pm_row(
                "4.1",
                "Operations",
                "NTP & Clock Synchronization",
                "Pass",
                f"{len(ntps)} NTP server(s) configured · Timezone: {tz_name}.",
                "Ensure target firewall uses the same authoritative NTP servers.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "4.1",
                "Operations",
                "NTP & Clock Synchronization",
                "Warn",
                f"No NTP servers configured · Timezone: {tz_name}.",
                "Configure redundant NTP servers on the target firewall for accurate logs and certificates.",
            )
        )

    # 4.2 Syslog / Logging
    logs = list(getattr(config, "logging_settings", ()) or ())
    if logs:
        rows.append(
            make_pm_row(
                "4.2",
                "Operations",
                "Syslog & Audit Logging",
                "Pass",
                f"{len(logs)} logging directive(s) configured.",
                "Verify SIEM/syslog forwarding and log severity parity after cutover.",
            )
        )
    else:
        rows.append(
            make_pm_row(
                "4.2",
                "Operations",
                "Syslog & Audit Logging",
                "Warn",
                "No logging directives detected in running configuration.",
                "Configure external syslog forwarding on the target firewall.",
            )
        )

    return {
        "vendor": "cisco_asa",
        "vendor_label": "Cisco ASA",
        "hostname": hostname,
        "subtitle": f"ASA {version} · {tz_name}",
        "rows": rows,
        "summary": summarize_pm_rows(rows),
        "legend": PM_LEGEND,
    }
