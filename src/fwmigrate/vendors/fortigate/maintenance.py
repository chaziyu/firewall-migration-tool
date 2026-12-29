"""FortiGate Preventive Maintenance (PM) evaluator."""

from __future__ import annotations

from datetime import date
from typing import Any

from fwmigrate.analysis.maintenance.contracts import PM_LEGEND, PMChecklistRow
from fwmigrate.analysis.maintenance.lifecycle import evaluate_fortigate_lifecycle
from fwmigrate.analysis.maintenance.shared import is_disabled, make_pm_row, summarize_pm_rows
from fwmigrate.analysis.security.exposure import clean_interface_name
from .derived import DerivedViews
from .extraction.source_metadata import FortiGateSourceMetadata
from .model.config import FortiGateConfig
from .security_audit import evaluate_fortigate_posture, find_fortigate_exposure
from .vpn_inspector import build_fortigate_vpn_inspector

# FortiOS `set timezone <code>` IDs for GMT+8
_FG_GMT8_CODES: dict[str, str] = {
    "55": "GMT+8 (Beijing, Hong Kong, Urumqi)",
    "56": "GMT+8 (Irkutsk, Ulaan Bataar)",
    "57": "GMT+8 (Kuala Lumpur, Singapore)",
    "58": "GMT+8 (Perth)",
    "59": "GMT+8 (Taipei)",
}


def _fg_allowaccess_ifaces(config: FortiGateConfig, proto: str) -> list[str]:
    """Return active non-zone interfaces whose allowaccess includes `proto`."""
    target = proto.lower()
    out: list[str] = []
    for iface in config.network.interfaces:
        if str(iface.type or "").strip().lower() == "zone":
            continue
        if is_disabled(iface.status):
            continue
        tokens = {str(t).strip().lower() for t in (iface.allowaccess or ()) if str(t).strip()}
        if target in tokens:
            name = clean_interface_name(iface.name)
            ip = str(iface.ip or "-").strip()
            out.append(f"{name} ({ip})" if ip and ip != "-" else name)
    return out


def _fg_extract_log_managers(config: FortiGateConfig) -> list[str]:
    """Return enabled remote log targets from typed FortiAnalyzer, FortiCloud, and Syslog models."""
    targets: list[str] = []
    faz_labels = {
        "fortianalyzer": "FortiAnalyzer",
        "fortianalyzer2": "FortiAnalyzer 2",
        "fortianalyzer3": "FortiAnalyzer 3",
    }
    for faz in config.logging.fortianalyzer_settings:
        if is_disabled(faz.status):
            continue
        enabled = str(faz.status or "").strip().lower() == "enable"
        server = str(faz.server or "").strip()
        if enabled or server:
            label = faz_labels.get(faz.target_name, "FortiAnalyzer")
            targets.append(f"{label} ({server})" if server else label)

    for fg_log in config.logging.log_fortiguard_settings:
        if is_disabled(fg_log.status):
            continue
        if str(fg_log.status or "").strip().lower() == "enable":
            targets.append("FortiCloud")

    syslog_labels = {
        "syslogd": "Syslog",
        "syslogd2": "Syslog 2",
        "syslogd3": "Syslog 3",
        "syslogd4": "Syslog 4",
    }
    for sys_log in config.logging.syslog_settings:
        if is_disabled(sys_log.status):
            continue
        enabled = str(sys_log.status or "").strip().lower() == "enable"
        server = str(sys_log.server or "").strip()
        if enabled or server:
            label = syslog_labels.get(sys_log.syslog_name, "Syslog")
            targets.append(f"{label} ({server})" if server else label)

    return targets


def _fg_mgmt_exposures(exposure: list[dict[str, Any]], proto: str) -> list[dict[str, Any]]:
    return [
        finding
        for finding in exposure
        if not str(finding.get("interface", "")).startswith("VIP:")
        and proto in (finding.get("protocols") or ())
    ]


def evaluate_fortigate_pm_checklist(
    config: FortiGateConfig,
    derived: DerivedViews,
    *,
    metadata: FortiGateSourceMetadata | None = None,
    lifecycle: dict[str, Any] | None = None,
    posture: dict[str, str] | None = None,
    exposure: list[dict[str, Any]] | None = None,
    today: date | None = None,
) -> dict[str, Any]:
    """Evaluate the 15 config-verifiable Preventive Maintenance checks for FortiGate."""
    global_cfg = config.system.global_settings[0] if config.system.global_settings else None
    hostname = str((global_cfg.hostname if global_cfg else None) or "Unknown")
    serial = str((metadata.serial_number if metadata else None) or "Unknown")
    model = str((metadata.hardware_model if metadata else None) or "Unknown")
    firmware = str((metadata.fortios_version if metadata else None) or "Unknown")

    lc = lifecycle or evaluate_fortigate_lifecycle(
        model,
        firmware,
        serial_raw=serial if serial != "Unknown" else None,
        cache_only=True,
        today=today,
    )
    pos = posture or evaluate_fortigate_posture(config, metadata=metadata)
    exp = exposure if exposure is not None else find_fortigate_exposure(config)
    vpn_tunnels = build_fortigate_vpn_inspector(config, derived)

    rows: list[PMChecklistRow] = []

    # 1.1 Hard Disk Space
    disk_val = pos.get("disk", "Unknown")
    disk_sub = pos.get("disk_sub", "")
    disk_status = "Pass" if disk_val.startswith("Yes") else "Info"
    rows.append(
        make_pm_row(
            "1.1",
            "Hardware Status",
            "Hard Disk Space",
            disk_status,
            f"{disk_val} — {disk_sub}" if disk_sub else disk_val,
            "Verify live disk usage < 80% in Log & Report > Log Settings > Local Logs."
            if disk_status == "Pass"
            else "Diskless/memory-only model; confirm remote log manager (FAZ/FortiCloud/Syslog) is active.",
        )
    )

    # 1.4 Interface Monitoring
    non_zones = [
        iface for iface in config.network.interfaces
        if str(iface.type or "").strip().lower() != "zone"
    ]
    enabled_if = [iface for iface in non_zones if not is_disabled(iface.status)]
    disabled_if = len(non_zones) - len(enabled_if)
    vlans = sum(
        1
        for iface in non_zones
        if iface.vlanid is not None or "vlan" in str(iface.type or "").lower()
    )
    rows.append(
        make_pm_row(
            "1.4",
            "Hardware Status",
            "Interface Monitoring",
            "Pass" if enabled_if else "Warn",
            f"{len(enabled_if)} enabled, {disabled_if} disabled, {vlans} VLAN/sub-interfaces ({len(non_zones)} total).",
            "Confirm physical link state and port utilization in Network > Interfaces.",
        )
    )

    # 3.1 Firewall Firmware Version
    fw_ver = str(lc.get("firmware_version") or firmware)
    fw_branch = str(lc.get("firmware_branch") or "Unknown")
    latest_in_branch = lc.get("latest_in_branch")
    branch_status = str(lc.get("branch_status") or "unknown")
    patch_status = str(lc.get("patch_status") or "unknown")
    if branch_status == "eos":
        fw_status = "Fail"
        fw_finding = f"FortiOS {fw_ver} (Branch {fw_branch} is End-of-Support)."
        fw_guide = "Plan upgrade to a supported FortiOS branch following the Fortinet upgrade path."
    elif patch_status == "update_available" and latest_in_branch:
        fw_status = "Warn"
        fw_finding = f"FortiOS {fw_ver} (latest in {fw_branch} branch is {latest_in_branch})."
        fw_guide = f"Review release notes and schedule patch upgrade to {latest_in_branch}."
    elif branch_status == "supported":
        fw_status = "Pass"
        fw_finding = f"FortiOS {fw_ver} (Branch {fw_branch} supported" + (
            f", up to date with {latest_in_branch})." if latest_in_branch else ")."
        )
        fw_guide = "Installed firmware is on a supported branch."
    else:
        fw_status = "Info"
        fw_finding = f"FortiOS {fw_ver} (lifecycle metadata unavailable)."
        fw_guide = "Verify recommended FortiOS release on Fortinet Support Portal."
    rows.append(make_pm_row("3.1", "Product Life Cycle", "Firewall Firmware Version", fw_status, fw_finding, fw_guide))

    # 3.2 Final Firmware Release (FFR)
    last_sup = str(lc.get("last_supported_firmware") or "Unknown")
    capped_eos = bool(lc.get("last_supported_capped_eos"))
    model_disp = str(lc.get("model_display") or model)
    if last_sup.lower() == "unknown":
        ffr_status = "Info"
        ffr_finding = f"Model {model_disp} — FFR not listed in offline catalog."
        ffr_guide = "Check Last Supported Firmware at support.fortinet.com/welcome/#/lifecycle."
    elif capped_eos:
        ffr_status = "Fail"
        ffr_finding = f"Model {model_disp} capped at {last_sup} (EOS branch)."
        ffr_guide = "Hardware can no longer run a supported FortiOS branch; plan hardware refresh."
    elif last_sup.lower() == "active":
        ffr_status = "Pass"
        ffr_finding = f"Model {model_disp} — Active (no Final Firmware Release cap announced)."
        ffr_guide = "No FFR restriction."
    else:
        ffr_status = "Warn"
        ffr_finding = f"Model {model_disp} — Final Firmware Release: {last_sup}."
        ffr_guide = f"Track lifecycle; hardware will not upgrade beyond {last_sup}."
    rows.append(make_pm_row("3.2", "Product Life Cycle", "Final Firmware Release (FFR)", ffr_status, ffr_finding, ffr_guide))

    # 3.3 End of Support (EOS)
    hw_status = str(lc.get("hw_status") or "unknown")
    hw_eos = lc.get("hw_eos") or "Not announced / Unknown"
    branch_eos = lc.get("branch_eos") or "Unknown"
    if hw_status == "eos" or branch_status == "eos":
        eos_status = "Fail"
    elif hw_status == "eos_soon" or branch_status == "eoes":
        eos_status = "Warn"
    elif hw_status in ("supported", "active") or branch_status == "supported":
        eos_status = "Pass"
    else:
        eos_status = "Info"
    rows.append(
        make_pm_row(
            "3.3",
            "Product Life Cycle",
            "End of Support (EOS)",
            eos_status,
            f"Hardware EoS: {hw_eos} · FortiOS {fw_branch} EoS: {branch_eos}.",
            "Plan hardware/firmware replacement before EoS."
            if eos_status in ("Fail", "Warn")
            else "Within active support lifecycle.",
        )
    )

    # 4.1 VPN Tunnels
    if not vpn_tunnels:
        vpn_status = "Info"
        vpn_finding = "No IPSec site-to-site tunnels configured."
        vpn_guide = "N/A unless VPN tunnels are expected."
    else:
        vpn_issues = sum(
            1
            for tunnel in vpn_tunnels
            if str(tunnel.get("health", "")).lower() in {"error", "fail", "critical", "warn", "warning"}
        )
        vpn_status = "Warn" if vpn_issues else "Pass"
        vpn_finding = f"{len(vpn_tunnels)} IPSec tunnel(s) configured" + (
            f" ({vpn_issues} with config/health warnings)." if vpn_issues else " (no config issues detected)."
        )
        vpn_guide = "Verify live tunnel up/down stats via CLI: get vpn ipsec tunnel summary."
    rows.append(make_pm_row("4.1", "VPN", "VPN Tunnels", vpn_status, vpn_finding, vpn_guide))

    # 5.1 Firewall Routing Table
    active_routes = [r for r in config.routing.static_routes if not is_disabled(r.status)]
    has_default = any(
        str(r.dst or "").strip() in {"0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0"}
        or (not r.dst and not r.dstaddr and bool(r.sdwan_zone))
        for r in active_routes
    )
    sdwan_members = sum(len(s.members or ()) for s in config.network.sdwan_settings)
    extras: list[str] = []
    if sdwan_members:
        extras.append(f"SD-WAN ({sdwan_members} members)")
    if config.routing.policy_routes:
        extras.append(f"{len(config.routing.policy_routes)} policy route(s)")
    if any(b.bgp_as or b.neighbors for b in config.routing.bgp_settings):
        extras.append("BGP")
    if any(o.router_id or o.areas for o in config.routing.ospf_settings):
        extras.append("OSPF")
    rt_finding = (
        f"{len(active_routes)} active static route(s) ({len(config.routing.static_routes) - len(active_routes)} disabled), "
        f"default route: {'Yes' if has_default else 'No'}."
    )
    if extras:
        rt_finding += " Also: " + ", ".join(extras) + "."
    rows.append(
        make_pm_row(
            "5.1",
            "Routing Table",
            "Firewall Routing Table",
            "Pass" if (active_routes or extras) else "Warn",
            rt_finding,
            "Review active routing table and gateway reachability in Network > Static Routes.",
        )
    )

    # 6.2 GUI Accessibility
    https_port = str(global_cfg.admin_sport if global_cfg and global_cfg.admin_sport else 443)
    http_port = str(global_cfg.admin_port if global_cfg and global_cfg.admin_port else 80)
    https_ifs = _fg_allowaccess_ifaces(config, "https")
    http_ifs = _fg_allowaccess_ifaces(config, "http")
    pub_gui = _fg_mgmt_exposures(exp, "HTTP") + _fg_mgmt_exposures(exp, "HTTPS")
    if any(f.get("severity") == "critical" for f in pub_gui):
        gui_status = "Fail"
        gui_guide = (
            "Restrict public GUI access with admin trusthosts or move management behind VPN/internal interface; disable HTTP."
        )
    elif pub_gui or http_ifs:
        gui_status = "Warn"
        gui_guide = "Prefer HTTPS-only management and restrict public interfaces with trusthosts."
    elif https_ifs:
        gui_status = "Pass"
        gui_guide = "Verify live web GUI login on management interface."
    else:
        gui_status = "Info"
        gui_guide = "No interface explicitly lists HTTPS allowaccess; verify GUI access method."
    gui_parts = [f"Ports: HTTPS {https_port} / HTTP {http_port}"]
    if https_ifs:
        gui_parts.append(f"HTTPS on {', '.join(https_ifs[:4])}")
    if http_ifs:
        gui_parts.append(f"HTTP on {', '.join(http_ifs[:4])}")
    rows.append(make_pm_row("6.2", "Configuration", "GUI Accessibility", gui_status, "; ".join(gui_parts) + ".", gui_guide))

    # 6.3 CLI/SSH Accessibility
    ssh_port = str(global_cfg.admin_ssh_port if global_cfg and global_cfg.admin_ssh_port else 22)
    ssh_ifs = _fg_allowaccess_ifaces(config, "ssh")
    pub_ssh = _fg_mgmt_exposures(exp, "SSH")
    if any(f.get("severity") == "critical" for f in pub_ssh):
        ssh_status = "Fail"
        ssh_guide = "Restrict public SSH access with admin trusthosts or disable SSH on WAN."
    elif pub_ssh:
        ssh_status = "Warn"
        ssh_guide = "SSH is on a public interface (trusthost restricted); verify authorized IPs."
    elif ssh_ifs:
        ssh_status = "Pass"
        ssh_guide = "Verify CLI/SSH login (`get system status`)."
    else:
        ssh_status = "Info"
        ssh_guide = "SSH allowaccess not explicitly enabled on any interface (use GUI CLI console if needed)."
    ssh_finding = (
        f"SSH port {ssh_port}; enabled on {', '.join(ssh_ifs[:4])}."
        if ssh_ifs
        else f"SSH port {ssh_port}; not enabled on any interface."
    )
    rows.append(make_pm_row("6.3", "Configuration", "CLI/SSH Accessibility", ssh_status, ssh_finding, ssh_guide))

    # 6.5 Firewall Date & Time (GMT+8 + NTP)
    tz_code = str((global_cfg.timezone if global_cfg and global_cfg.timezone else None) or "-").strip()
    ntp_cfg = config.system.ntp_settings[0] if config.system.ntp_settings else None
    ntp_enabled = bool(ntp_cfg) and str(ntp_cfg.ntpsync or "enable").strip().lower() != "disable"
    ntp_server_list = [s.server for s in (ntp_cfg.ntpservers if ntp_cfg else ()) if s.server]
    if ntp_cfg and str(ntp_cfg.type or "").strip().lower() == "fortiguard" and not ntp_server_list:
        ntp_server_list = ["FortiGuard"]
    ntp_servers = ", ".join(ntp_server_list) if ntp_server_list else "Not configured"
    is_gmt8 = tz_code in _FG_GMT8_CODES
    tz_label = _FG_GMT8_CODES.get(tz_code, f"Code {tz_code}" if tz_code != "-" else "Not explicitly set (default)")
    if is_gmt8 and ntp_enabled:
        dt_status = "Pass"
        dt_guide = "Timezone is GMT+8 and NTP sync is enabled."
    elif not ntp_enabled and not is_gmt8:
        dt_status = "Warn"
        dt_guide = "Set timezone to GMT+8 (e.g. code 57 Kuala Lumpur/Singapore) and enable NTP sync."
    elif not is_gmt8:
        dt_status = "Warn"
        dt_guide = "Confirm timezone matches GMT+8 requirement in System > Settings."
    else:
        dt_status = "Warn"
        dt_guide = "Enable NTP synchronization in System > Settings (`config system ntp`)."
    rows.append(
        make_pm_row(
            "6.5",
            "Configuration",
            "Firewall Date & Time",
            dt_status,
            f"Timezone: {tz_label} · NTP: {'Enabled' if ntp_enabled else 'Disabled/Default'} ({ntp_servers}).",
            dt_guide,
        )
    )

    # 6.6 Firewall Internet Access
    inet_val = pos.get("internet", "Unknown")
    inet_sub = pos.get("internet_sub", "")
    inet_status = "Pass" if inet_val.startswith("Connected") else "Info"
    rows.append(
        make_pm_row(
            "6.6",
            "Configuration",
            "Firewall Internet Access",
            inet_status,
            f"{inet_val} ({inet_sub})." if inet_sub else inet_val,
            "Matches expected connectivity posture."
            if inet_status == "Pass"
            else "Config indicates internal/air-gapped posture; confirm against site design.",
        )
    )

    # 6.7 High Availability
    ha = config.system.ha_settings[0] if config.system.ha_settings else None
    ha_enabled = bool(ha and ha.mode and str(ha.mode).strip().lower() != "standalone")
    if ha_enabled and ha is not None:
        hb = ha.hbdev or ", ".join(ha.monitor or ()) or "—"
        ha_status = "Pass"
        ha_finding = (
            f"HA Enabled ({ha.mode or 'Cluster'}, group '{ha.group_name or '—'}', "
            f"priority {ha.priority if ha.priority is not None else '—'}, heartbeat: {hb})."
        )
        ha_guide = "Verify HA cluster sync status and secondary member health in System > HA."
    else:
        ha_status = "Info"
        ha_finding = "Standalone mode (HA not configured)."
        ha_guide = "No HA cluster configured; skip HA sync check."
    rows.append(make_pm_row("6.7", "Configuration", "High Availability", ha_status, ha_finding, ha_guide))

    # 6.8 Logging (Event Log)
    mem_enabled = any(str(m.status or "").strip().lower() == "enable" for m in config.logging.log_memory_settings)
    local_log_on = disk_val.startswith("Yes") or mem_enabled
    implicit_log = (config.logging.log_settings[0].fwpolicy_implicit_log if config.logging.log_settings else None) or "-"
    rows.append(
        make_pm_row(
            "6.8",
            "Configuration",
            "Logging (Event Log)",
            "Pass" if local_log_on else "Warn",
            f"Local storage: {disk_val}. Implicit policy log: {implicit_log}.",
            "Review critical errors/warnings from past 3 months in Log & Report > System Events.",
        )
    )

    # 6.9 Log Manager
    log_mgrs = _fg_extract_log_managers(config)
    rows.append(
        make_pm_row(
            "6.9",
            "Configuration",
            "Log Manager",
            "Pass" if log_mgrs else "Warn",
            "Configured: " + ", ".join(log_mgrs) + "."
            if log_mgrs
            else "No FortiAnalyzer, FortiCloud, or Syslog server enabled.",
            "Confirm log transmission status in Log & Report > Log Settings."
            if log_mgrs
            else "Configure FortiAnalyzer, FortiCloud, or Syslog for centralized log retention.",
        )
    )

    # 6.10 Backup Configurations
    rows.append(
        make_pm_row(
            "6.10",
            "Configuration",
            "Backup Configurations",
            "Pass",
            f"Valid FortiOS backup parsed — Hostname: {hostname}, Model: {model_disp}, S/N: {serial}, Firmware: {firmware}.",
            "Archive this sanitized backup snapshot per change-management policy.",
        )
    )

    return {
        "vendor": "fortigate",
        "vendor_label": "FortiGate",
        "hostname": hostname,
        "subtitle": f"{model_disp} · FortiOS {firmware} · S/N {serial}",
        "rows": rows,
        "summary": summarize_pm_rows(rows),
        "legend": PM_LEGEND,
    }
