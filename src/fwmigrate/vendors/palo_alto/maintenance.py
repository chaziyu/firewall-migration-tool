"""Palo Alto PAN-OS Preventive Maintenance (PM) evaluator."""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any

from fwmigrate.analysis.maintenance.contracts import PM_LEGEND, PMChecklistRow
from fwmigrate.analysis.maintenance.lifecycle import evaluate_paloalto_lifecycle
from fwmigrate.analysis.maintenance.shared import is_yes, make_pm_row, summarize_pm_rows
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .security_audit import evaluate_paloalto_posture, find_paloalto_exposure
from .source_model import PANOSDerivedViews

# Common PAN-OS IANA / POSIX timezone strings for GMT+8
_PA_GMT8_TOKENS = (
    "asia/singapore",
    "asia/kuala_lumpur",
    "asia/hong_kong",
    "asia/shanghai",
    "asia/taipei",
    "asia/manila",
    "asia/brunei",
    "asia/macau",
    "asia/kuching",
    "australia/perth",
    "etc/gmt-8",
    "gmt+8",
    "utc+8",
    "+08",
)


def _pa_extract_ntp_servers(ntp_servers: dict[str, Any] | None) -> tuple[str, str]:
    if not isinstance(ntp_servers, dict):
        return "-", "-"

    def _addr(key: str) -> str:
        node = ntp_servers.get(key)
        if isinstance(node, dict):
            return str(node.get("ntp-server-address") or node.get("address") or "-").strip() or "-"
        if isinstance(node, str) and node.strip():
            return node.strip()
        return "-"

    return _addr("primary-ntp-server"), _addr("secondary-ntp-server")


def evaluate_paloalto_pm_checklist(
    config: PANOSConfig,
    derived: PANOSDerivedViews,
    *,
    lifecycle: dict[str, Any] | None = None,
    posture: dict[str, str] | None = None,
    exposure: list[dict[str, Any]] | None = None,
    today: date | None = None,
) -> dict[str, Any]:
    """Evaluate the 10 config-verifiable Preventive Maintenance checks for Palo Alto."""
    sys_cfg = config.system.system_settings[0] if config.system.system_settings else None
    ha = config.system.ha_configs[0] if config.system.ha_configs else None
    hostname = str((sys_cfg.hostname if sys_cfg and sys_cfg.hostname else config.hostname) or "Unknown")
    sw_version = str(config.detail_version or config.source_version or "Unknown")
    timezone = str((sys_cfg.timezone if sys_cfg and sys_cfg.timezone else None) or "-")

    ref_today = today or date.today()
    lc = lifecycle or evaluate_paloalto_lifecycle(
        sw_version,
        is_exact_version=bool(config.detail_version),
        cache_only=True,
        today=ref_today,
    )
    pos = posture or evaluate_paloalto_posture(config, derived)
    exp = exposure if exposure is not None else find_paloalto_exposure(config, derived)

    rows: list[PMChecklistRow] = []

    # 1.1 Hard Disk Space
    disk_sub = pos.get("disk_sub", "")
    rows.append(
        make_pm_row(
            "1.1",
            "Hardware Status",
            "Hard Disk Space",
            "Pass",
            f"{pos.get('disk', 'Yes (PAN-OS Local Disk)')} — {disk_sub}"
            if disk_sub
            else pos.get("disk", "Yes (PAN-OS Local Disk)"),
            "Verify all disk partitions < 90% via CLI: show system disk-space.",
        )
    )

    # 1.4 Firewall Port Monitoring
    eth_ifs = [i for i in config.network.interfaces if i.interface_family == "ethernet"]
    ae_ifs = [i for i in config.network.interfaces if i.interface_family == "aggregate-ethernet"]
    active_eth = [i for i in eth_ifs if str(i.link_state or "").strip().lower() != "down"]
    rows.append(
        make_pm_row(
            "1.4",
            "Hardware Status",
            "Firewall Port Monitoring",
            "Pass" if active_eth else "Warn",
            (
                f"{len(active_eth)} active Ethernet interface(s) ({len(eth_ifs) - len(active_eth)} disabled), "
                f"{len(ae_ifs)} AE interface(s), {len(config.network.zones)} zone(s)."
            ),
            "Verify physical link state in Network > Interfaces > Ethernet.",
        )
    )

    # 4.2 GUI Accessibility
    mgmt_ip = str((sys_cfg.ip_address if sys_cfg and sys_cfg.ip_address else None) or "Not configured")
    permitted_list = [p for p in (sys_cfg.permitted_ip or () if sys_cfg else ()) if p]
    permitted = ", ".join(permitted_list) if permitted_list else "Any (Unrestricted)"
    service = (sys_cfg.service if sys_cfg else None) or {}
    https_on = not is_yes(service.get("disable-https"))
    http_on = not is_yes(service.get("disable-http"))
    pub_gui = [f for f in exp if any(p in ("HTTP", "HTTPS") for p in (f.get("protocols") or ()))]
    if any(f.get("severity") == "critical" for f in pub_gui):
        gui_status = "Fail"
        gui_guide = "Restrict public management GUI with permitted-ip and disable HTTP."
    elif http_on or pub_gui or permitted.startswith("Any"):
        gui_status = "Warn"
        gui_guide = "Disable HTTP if enabled and configure Permitted IP Addresses on management interface."
    elif https_on:
        gui_status = "Pass"
        gui_guide = "HTTPS enabled with Permitted IPs restricted; verify live web login."
    else:
        gui_status = "Info"
        gui_guide = "HTTPS is disabled on management interface; verify GUI access path."
    rows.append(
        make_pm_row(
            "4.2",
            "Configuration",
            "GUI Accessibility",
            gui_status,
            f"Mgmt IP: {mgmt_ip} · HTTPS: {'Enabled' if https_on else 'Disabled'}, HTTP: {'Enabled' if http_on else 'Disabled'} · Permitted IPs: {permitted}.",
            gui_guide,
        )
    )

    # 4.3 CLI/SSH Accessibility
    ssh_on = not is_yes(service.get("disable-ssh"))
    pub_ssh = [f for f in exp if "SSH" in (f.get("protocols") or ())]
    if any(f.get("severity") == "critical" for f in pub_ssh):
        ssh_status = "Fail"
        ssh_guide = "Restrict public SSH management with permitted-ip."
    elif pub_ssh or (ssh_on and permitted.startswith("Any")):
        ssh_status = "Warn"
        ssh_guide = "Configure Permitted IP Addresses on management interface to limit SSH exposure."
    elif ssh_on:
        ssh_status = "Pass"
        ssh_guide = "SSH enabled with Permitted IPs restricted; verify SSH login."
    else:
        ssh_status = "Info"
        ssh_guide = "SSH is disabled on management interface."
    rows.append(
        make_pm_row(
            "4.3",
            "Configuration",
            "CLI/SSH Accessibility",
            ssh_status,
            f"SSH: {'Enabled' if ssh_on else 'Disabled'} on {mgmt_ip} · Permitted IPs: {permitted}.",
            ssh_guide,
        )
    )

    # 4.4 Firewall Firmware Version
    pa_branch = str(lc.get("panos_branch") or "Unknown")
    branch_status = str(lc.get("branch_status") or "unknown")
    patch_status = str(lc.get("patch_status") or "unknown")
    latest_in_branch = lc.get("latest_in_branch")
    branch_eos = lc.get("branch_eos") or "Unknown"
    if branch_status == "eos":
        fw_status = "Fail"
        fw_finding = f"PAN-OS {sw_version} (Branch {pa_branch} reached EOL on {branch_eos})."
        fw_guide = "Plan upgrade to a supported PAN-OS release."
    elif patch_status == "update_available" and latest_in_branch:
        fw_status = "Warn"
        fw_finding = f"PAN-OS {sw_version} (Branch {pa_branch} EoS: {branch_eos}; latest: {latest_in_branch})."
        fw_guide = f"Check Preferred release in Device > Software (latest in branch: {latest_in_branch})."
    elif branch_status == "supported":
        fw_status = "Pass"
        fw_finding = f"PAN-OS {sw_version} (Branch {pa_branch} supported until {branch_eos})."
        fw_guide = "Confirm preferred release via `request system software info preferred`."
    else:
        fw_status = "Info"
        fw_finding = f"PAN-OS {sw_version} (lifecycle metadata unavailable)."
        fw_guide = "Verify PAN-OS version & preferred release in Device > Software."
    rows.append(make_pm_row("4.4", "Configuration", "Firewall Firmware Version", fw_status, fw_finding, fw_guide))

    # 4.5 Firewall Date & Time (GMT+8 + NTP)
    p_ntp, s_ntp = _pa_extract_ntp_servers(sys_cfg.ntp_servers if sys_cfg else None)
    has_ntp = (p_ntp not in ("", "-")) or (s_ntp not in ("", "-"))
    is_gmt8 = any(tok in timezone.lower() for tok in _PA_GMT8_TOKENS)
    if is_gmt8 and has_ntp:
        dt_status = "Pass"
        dt_guide = "Timezone is GMT+8 and NTP server(s) configured; verify live sync with `show ntp`."
    elif not has_ntp:
        dt_status = "Warn"
        dt_guide = "Configure primary/secondary NTP servers and confirm GMT+8 timezone (`show clock` / `show ntp`)."
    else:
        dt_status = "Warn"
        dt_guide = "Confirm timezone matches GMT+8 requirement (`show clock`)."
    ntp_txt = ", ".join(x for x in (p_ntp, s_ntp) if x and x != "-") or "Not configured"
    rows.append(
        make_pm_row(
            "4.5",
            "Configuration",
            "Firewall Date & Time",
            dt_status,
            f"Timezone: {timezone} · NTP Servers: {ntp_txt}.",
            dt_guide,
        )
    )

    # 4.6 Firewall Internet Access
    inet_val = pos.get("internet", "Unknown")
    inet_sub = pos.get("internet_sub", "")
    inet_status = "Pass" if inet_val.startswith("Connected") else "Info"
    rows.append(
        make_pm_row(
            "4.6",
            "Configuration",
            "Firewall Internet Access",
            inet_status,
            f"{inet_val} ({inet_sub})." if inet_sub else inet_val,
            "Verify external connectivity via CLI: ping host 8.8.8.8.",
        )
    )

    # 4.7 High Availability
    if ha is not None and is_yes(ha.enabled):
        group = ha.group if isinstance(ha.group, dict) else {}
        mode_map = group.get("mode") if isinstance(group.get("mode"), dict) else (ha.mode if isinstance(ha.mode, dict) else {})
        mode_lbl = "Active-Active" if "active-active" in mode_map else "Active-Passive"
        group_id = group.get("group-id") or "—"
        peer_ip = group.get("peer-ip") or "—"
        iface_map = ha.interface if isinstance(ha.interface, dict) else {}
        ha1 = iface_map.get("ha1") if isinstance(iface_map.get("ha1"), dict) else {}
        ha1_port = ha1.get("port") or "—"
        ha_status = "Pass"
        ha_finding = f"HA Enabled ({mode_lbl}, Group {group_id}, Peer {peer_ip}, HA1 {ha1_port})."
        ha_guide = "Verify HA peer state and config sync in Main Dashboard > HA."
    else:
        ha_status = "Info"
        ha_finding = "Standalone mode (HA not configured)."
        ha_guide = "No HA configured; skip HA sync check."
    rows.append(make_pm_row("4.7", "Configuration", "High Availability (if any)", ha_status, ha_finding, ha_guide))

    # 4.8 Event Logging (+ dynamic 3-month PAN-OS log filter)
    three_months_ago = (ref_today - timedelta(days=90)).strftime("%Y/%m/%d")
    pa_filter = (
        f"(receive_time geq '{three_months_ago} 00:00:00') and "
        "((severity eq critical) or (severity eq high) or (severity eq medium))"
    )
    syslog_count = len(config.logging.syslog_server_profiles)
    log_fwd_count = len(config.logging.log_forwarding_profiles)
    rows.append(
        make_pm_row(
            "4.8",
            "Configuration",
            "Event Logging",
            "Pass" if (syslog_count or log_fwd_count) else "Info",
            f"{syslog_count} Syslog profile(s), {log_fwd_count} Log Forwarding profile(s).",
            f"Monitor > Logs > System filter (past 90 days): {pa_filter}",
        )
    )

    # 4.9 Backup Configurations
    rows.append(
        make_pm_row(
            "4.9",
            "Configuration",
            "Backup Configurations",
            "Pass",
            f"Valid PAN-OS XML backup parsed — Hostname: {hostname}, PAN-OS: {sw_version}.",
            "Archive this backup snapshot per change-management policy.",
        )
    )

    return {
        "vendor": "palo_alto",
        "vendor_label": "Palo Alto",
        "hostname": hostname,
        "subtitle": f"PAN-OS {sw_version} · {timezone}",
        "rows": rows,
        "summary": summarize_pm_rows(rows),
        "legend": PM_LEGEND,
    }
