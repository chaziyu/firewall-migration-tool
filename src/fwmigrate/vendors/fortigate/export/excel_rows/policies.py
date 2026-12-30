"""FortiGate Excel row builders (policies)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Iterator, Sequence


from ...reporting.firewall import policy_decision, policy_positions
from ...reporting.nat import policy_nat_review
from ...reporting.system import fctems_configuration_state
from ...relationships.references import (
    ReferenceKind,
)
from ...relationships.references.dns import (
    index_dns_domain_filter_tables,
    resolve_dns_domain_filter_table,
)
from ...relationships.references.internet_service import resolve_internet_service_name
from ...relationships.references.resolver import resolve_scoped_reference
from ...relationships.references.rules.firewall import resolve_proxy_address_refs
from ..excel_common import (
    _VISIBLE_MODEL_FIELDS_BY_SHEET,
    _add_analysis_status,
    _additional_settings,
    _enabled_text,
    _model_rows,
    _nat_type,
    _overlay_safe_raw,
)

if TYPE_CHECKING:
    from ..excel import _ExcelContext


def _policy_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    counts, nat = context.report_context.policy_nat_index
    for item, position in policy_positions(context.config.firewall.firewall_policies):
        decision = policy_decision(item, context.derived.effective_values)
        key = (item.vdom, item.policy_id)
        entries = nat.get(key, ())
        reasons = policy_nat_review(key, counts, entries)
        nat_items = entries if item.policy_id is not None and counts[key] == 1 else ()
        destination_services = [resolve_internet_service_name(context.derived.references, vdom=item.vdom, name=name)
                                for name in item.internet_service_name or ()]
        source_services = [resolve_internet_service_name(context.derived.references, vdom=item.vdom, name=name)
                           for name in item.internet_service_src_name or ()]
        mapping_issues = [
            f"Internet service {name!r} is {status.lower()} in this VDOM."
            for names, resolutions in ((item.internet_service_name or (), destination_services),
                                       (item.internet_service_src_name or (), source_services))
            for name, (status, _) in zip(names, resolutions) if status != "Resolved"
        ]
        row = {
            "Rule #": item.policy_id,
            "Policy Order": position,
            "Action Origin": decision["action_origin"].upper().replace(" ", "_"),
            "Status Origin": decision["status_origin"].upper().replace(" ", "_"),
            "Action Evidence": decision["action_evidence_status"],
            "Status Evidence": decision["status_evidence_status"],
            "Semantic State": decision["semantic_state"],
            "Address Family": decision["address_family"],
            "Policy Name": item.name,
            "Source Interface": item.srcintf,
            "Source Addresses": item.srcaddr,
            "Source IPv6 Addresses": item.srcaddr6,
            "Source IPv6 Address Negate": item.srcaddr6_negate,
            "Destination Interface": item.dstintf,
            "Destination Addresses": item.dstaddr,
            "Destination IPv6 Addresses": item.dstaddr6,
            "Destination IPv6 Address Negate": item.dstaddr6_negate,
            "Services": item.service,
            "Action": decision["effective_action"],
            "Schedule": item.schedule,
            "NAT Enabled": _enabled_text(item.nat),
            "UTM Status": item.utm_status,
            "Source Address Negate": item.srcaddr_negate,
            "Destination Address Negate": item.dstaddr_negate,
            "User Groups": item.groups,
            "Users": item.users,
            "Service Negate": item.service_negate,
            "VPN Tunnel": item.vpntunnel,
            "Security Profile Group": item.profile_group,
            "Protocol Options": item.profile_protocol_options,
            "DLP Profile": item.dlp_profile,
            "Match VIP": item.match_vip,
            "Match VIP Only": item.match_vip_only,
            "Forward Shaper": item.traffic_shaper,
            "Reverse Shaper": item.traffic_shaper_reverse,
            "ZTNA Status": item.ztna_status,
            "Timeout Send RST": item.timeout_send_rst,
            "ASIC Offload": item.auto_asic_offload,
            "NP Acceleration": item.np_acceleration,
            "Session TTL": item.session_ttl,
            "ZTNA EMS Tags": item.ztna_ems_tag,
            "Per-IP Shaper": item.per_ip_shaper,
            "Antivirus": item.av_profile,
            "IPS Sensor": item.ips_sensor,
            "Web Filter": item.webfilter_profile,
            "Application List": item.application_list,
            "DNS Filter": item.dnsfilter_profile,
            "SSL/SSH Profile": item.ssl_ssh_profile,
            "CASB Profile": item.casb_profile,
            "ICAP Profile": item.icap_profile,
            "Virtual Patch Profile": item.virtual_patch_profile,
            "Log Setting": item.logtraffic,
            "Comments": item.comments,
            "Status": _enabled_text(decision["effective_status"]),
            "Inspection Mode": item.inspection_mode,
            "Profile Type": item.profile_type,
            "Internet Service Enabled": item.internet_service,
            "Internet Service Names": item.internet_service_name,
            "Internet Service Catalog IDs": [target.internet_service_id for status, target in destination_services if target and target.internet_service_id is not None],
            "Internet Service Mapping Review": "; ".join(
                f"{name}: {status}" for name, (status, _) in zip(item.internet_service_name or (), destination_services)
            ),
            "Source Internet Service Enabled": item.internet_service_src,
            "Source Internet Service Names": item.internet_service_src_name,
            "Source Internet Service Catalog IDs": [target.internet_service_id for status, target in source_services if target and target.internet_service_id is not None],
            "Source Internet Service Mapping Review": "; ".join(
                f"{name}: {status}" for name, (status, _) in zip(item.internet_service_src_name or (), source_services)
            ),
            "SNAT Type": "; ".join(_nat_type(entry.translation_type) for entry in nat_items) or None,
            "SNAT Address": (nat_items[0].source_address_display if len(nat_items) == 1 else
                [f"{_nat_type(entry.translation_type)}: {entry.source_address_display}" for entry in nat_items]),
            "NAT Applicability": "; ".join(entry.applicability for entry in nat_items) or None,
            "IP Pool Name": (list(nat_items[0].pool_names) if len(nat_items) == 1 else
                [f"{_nat_type(entry.translation_type)}: {', '.join(entry.pool_names) or 'Not specified'}" for entry in nat_items]),
            "VDOM": item.vdom,
            "Source Explicit Fields": sorted(item.explicit_fields),
            "Additional Settings": _additional_settings(
                item,
                represented_fields=_VISIBLE_MODEL_FIELDS_BY_SHEET["Policies"],
            ),
        }
        _add_analysis_status(
            row,
            context,
            vdom=item.vdom,
            names=(item.name, item.policy_id),
            domains=('policy', 'nat'),
            extra_reasons=(*reasons, *mapping_issues),
        )
        _overlay_safe_raw(row, row["Additional Settings"], headers)
        yield row

def _security_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    return _model_rows(
        context, context.config.firewall.security_policies, headers,
        {"Policy ID": "policy_id", "Action": "action", "Application Categories": "app_category", "VDOM": "vdom"},
        domains=("security_policy",),
    )

def _dos_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for policy in context.config.firewall.dos_policies:
        anomalies = policy.anomalies or [None]
        for anomaly in anomalies:
            row = {
                "Policy ID": policy.policy_id, "Policy Status": policy.status,
                "Anomaly": anomaly.name if anomaly else None,
                "Anomaly Status": anomaly.status if anomaly else None,
                "Threshold": anomaly.threshold if anomaly else None,
                "Action": anomaly.action if anomaly else None,
                "Action Review": "Explicit block" if anomaly and anomaly.action and anomaly.action.lower() == "block" and "action" in anomaly.explicit_fields else None,
                "Log": anomaly.log if anomaly else None,
                "Log Packet": anomaly.log_packet if anomaly else None,
                "Interfaces": policy.interface, "Source Addresses": policy.srcaddr,
                "Destination Addresses": policy.dstaddr, "Services": policy.service,
                "VDOM": policy.vdom,
                "Additional Settings": _additional_settings(policy, sheet_name="DoS Policies"),
            }
            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=policy.vdom, names=(policy.policy_id, anomaly.name if anomaly else None))
            yield row

def _shaping_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for policy in context.config.network.shaping_policies:
        def resolve(kind: ReferenceKind, name: str | None):
            status, target = resolve_scoped_reference(
                context.derived.references, kind=kind, vdom=policy.vdom, name=name
            )
            return target, status

        forward, forward_status = resolve(ReferenceKind.TRAFFIC_SHAPER, policy.traffic_shaper)
        reverse, reverse_status = resolve(ReferenceKind.TRAFFIC_SHAPER, policy.traffic_shaper_reverse)
        per_ip, per_ip_status = resolve(ReferenceKind.PER_IP_SHAPER, policy.per_ip_shaper)
        statuses = [(label, name, status) for label, name, status in (
            ("forward", policy.traffic_shaper, forward_status),
            ("reverse", policy.traffic_shaper_reverse, reverse_status),
            ("per-ip", policy.per_ip_shaper, per_ip_status),
        ) if name and status != "Resolved"]
        missing = [f"{label}: {name} ({status})" for label, name, status in statuses]
        row = {
            "Order": policy.order, "Policy ID": policy.policy_id, "Status": policy.status,
            "Source Interfaces": policy.srcintf, "Destination Interfaces": policy.dstintf,
            "Source Addresses": policy.srcaddr, "Destination Addresses": policy.dstaddr,
            "Services": policy.service, "Schedule": policy.schedule,
            "Forward Shaper": policy.traffic_shaper,
            "Forward Guaranteed Bandwidth": forward.guaranteed_bandwidth if forward else None,
            "Forward Maximum Bandwidth": forward.maximum_bandwidth if forward else None,
            "Forward Unit": forward.bandwidth_unit if forward else None,
            "Reverse Shaper": policy.traffic_shaper_reverse,
            "Reverse Guaranteed Bandwidth": reverse.guaranteed_bandwidth if reverse else None,
            "Reverse Maximum Bandwidth": reverse.maximum_bandwidth if reverse else None,
            "Reverse Unit": reverse.bandwidth_unit if reverse else None,
            "Per-IP Shaper": policy.per_ip_shaper,
            "Per-IP Maximum Bandwidth": per_ip.max_bandwidth if per_ip else None,
            "Per-IP Unit": per_ip.bandwidth_unit if per_ip else None,
            "VDOM": policy.vdom, "Reference Status": "; ".join(missing) or ("Resolved" if any((policy.traffic_shaper, policy.traffic_shaper_reverse, policy.per_ip_shaper)) else "No shaper references"),
            "Additional Settings": _additional_settings(policy, sheet_name="Shaping Policies"),
        }
        _overlay_safe_raw(row, row["Additional Settings"], headers)
        _add_analysis_status(row, context, vdom=policy.vdom, names=(policy.policy_id,))
        yield row

def _multicast_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    rows = list(_model_rows(context, context.config.firewall.multicast_policies, headers, {
        "Policy ID": "policy_id", "UUID": "uuid", "Source Interfaces": "srcintf", "Destination Interfaces": "dstintf",
        "Source Addresses": "srcaddr", "Multicast Destinations": "dstaddr", "Action": "action", "VDOM": "vdom",
    }, domains=("multicast_policy",)))
    for item, row in zip(context.config.firewall.multicast_policies, rows, strict=True):
        relations = context.derived.multicast_policy_references.get((item.vdom or "root", item.policy_id), {})
        row["Source Address Resolution"] = relations.get("srcaddr", ())
        row["Destination Resolution"] = relations.get("dstaddr", ())
    return rows

def _ips_sensor_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        context.config.security.ips_sensors,
        headers,
        {
            "Name": "name",
            "Description": "comment",
            "Block Malicious URL": "block_malicious_url",
            "Scan Botnet Connections": "scan_botnet_connections",
            "Extended Log": "extended_log",
            "Replacement Message Group": "replacemsg_group",
            "Entry Count": lambda item: len(item.entries),
            "VDOM": "vdom",
        },
        domains=('ips_sensor',),
    )

def _ips_entry_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> Iterator[dict[str, Any]]:

    for sensor in context.config.security.ips_sensors:
        for item in sensor.entries:
            row = {
                "Sensor": sensor.name,
                "Entry ID": item.id,
                "Signature IDs": item.rule,
                "CVEs": item.cve,
                "Applications": item.application,
                "OS": item.os,
                "Protocols": item.protocol,
                "Severities": item.severity,
                "Location": item.location,
                "Default Action Filter": item.default_action,
                "Default Status Filter": item.default_status,
                "Action": item.action,
                "Status": item.status,
                "Log": item.log,
                "Log Packet": item.log_packet,
                "Log Attack Context": item.log_attack_context,
                "Rate Count": item.rate_count,
                "Rate Duration": item.rate_duration,
                "Rate Mode": item.rate_mode,
                "Rate Track": item.rate_track,
                "Quarantine": item.quarantine,
                "Quarantine Expiry": item.quarantine_expiry,
                "Quarantine Log": item.quarantine_log,
                "Vulnerability Types": item.vuln_type,
                "Last Modified Filter": item.last_modified,
                "VDOM": sensor.vdom,
                "Additional Settings": _additional_settings(item, sheet_name="IPS Sensor Entries"),
            }

            _overlay_safe_raw(row, row["Additional Settings"], headers)
            _add_analysis_status(row, context, vdom=sensor.vdom, names=(sensor.name, item.id), domains=('ips_sensor',))

            yield row

def _ips_exempt_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for sensor in context.config.security.ips_sensors:
        for entry in sensor.entries:
            for item in entry.exempt_ips:
                row = {
                        "Sensor": sensor.name,
                        "Entry ID": entry.id,
                        "Exempt IP ID": item.id,
                        "Source IP": item.src_ip,
                        "Destination IP": item.dst_ip,
                        "VDOM": sensor.vdom,
                        "Additional Settings": _additional_settings(item, sheet_name="IPS Exempt IPs"),
                    }
                _add_analysis_status(row, context, vdom=sensor.vdom, names=(sensor.name, entry.id, item.id), domains=('ips_sensor',))
                yield row

def _security_profile_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> list[dict[str, Any]]:
    return _model_rows(
        context,
        context.config.security.profile_groups,
        headers,
        {
            "Name": "name",
            "Antivirus": "av_profile",
            "IPS Sensor": "ips_sensor",
            "Application List": "application_list",
            "Web Filter": "webfilter_profile",
            "DNS Filter": "dnsfilter_profile",
            "File Filter": "file_filter_profile",
            "SSL/SSH Profile": "ssl_ssh_profile",
            "VDOM": "vdom",
        },
        domains=('profile_group',),
    )

def _web_search_engine_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.security.web_filter_search_engines:
        yield {
            "Name": item.name, "VDOM": item.vdom, "Hostname": item.hostname,
            "URL": item.url, "Query": item.query, "Charset": item.charset,
            "Safe Search": item.safesearch, "Safe Search String": item.safesearch_str,
            "Additional Settings": _additional_settings(item),
        }

def _icap_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.security.icap_profiles:
        yield {
            "Name": item.name, "VDOM": item.vdom, "Request": item.request,
            "Response": item.response, "Request Server": item.request_server,
            "Response Server": item.response_server, "Request Path": item.request_path,
            "Response Path": item.response_path, "Request Failure": item.request_failure,
            "Response Failure": item.response_failure, "Response Default Action": item.respmod_default_action,
            "Streaming Bypass": item.streaming_content_bypass, "File Transfer": item.file_transfer,
            "File Transfer Server": item.file_transfer_server, "File Transfer Path": item.file_transfer_path,
            "Methods": item.methods, "Timeout": item.timeout, "Preview": item.preview,
            "Preview Data Length": item.preview_data_length,
            "Headers": [header.model_dump(mode="json") for header in item.headers],
            "Additional Settings": _additional_settings(item),
        }

def _virtual_patch_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.security.virtual_patch_profiles:
        yield {
            "Name": item.name, "VDOM": item.vdom, "Severity": item.severity,
            "Action": item.action, "Logging": item.log, "Comment": item.comment,
            "Additional Settings": _additional_settings(item),
        }

def _fctems_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.identity.forticlient_ems_entries:
        state = fctems_configuration_state(item)
        if state == "Empty slot":
            continue
        yield {
            "Configuration State": state,
            "ID": item.id, "Name": item.name, "Status": item.status, "Server": item.server,
            "HTTPS Port": item.https_port, "Source IP": item.source_ip,
            "Interface Selection": item.interface_select_method, "Interface": item.interface,
            "Capabilities": item.capabilities, "Pull Tags": item.pull_tags,
            "Pull Vulnerabilities": item.pull_vulnerabilities, "Pull Malware Hash": item.pull_malware_hash,
            "Pull Sysinfo": item.pull_sysinfo, "Certificate": item.certificate,
            "Verifying CA": item.verifying_ca, "Tenant ID": item.tenant_id,
            "Cloud Access Key Configured": item.access_key_configured,
            "Additional Settings": _additional_settings(item),
        }

def _ssh_setting_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.config.certificates.ssh_settings:
        yield {
            "CA Name": item.caname, "Untrusted CA Name": item.untrusted_caname,
            "Host Trusted Checking": item.host_trusted_checking,
            "DSA Host Key": item.hostkey_dsa1024, "ECDSA 256 Host Key": item.hostkey_ecdsa256,
            "ECDSA 384 Host Key": item.hostkey_ecdsa384, "ECDSA 521 Host Key": item.hostkey_ecdsa521,
            "ED25519 Host Key": item.hostkey_ed25519, "RSA 2048 Host Key": item.hostkey_rsa2048,
            "Additional Settings": _additional_settings(item),
        }

def _ssh_local_credential_rows(items: Sequence[Any]) -> Iterator[dict[str, Any]]:
    for item in items:
        yield {
            "Name": item.name, "Source": item.source,
            "Private Key Configured": item.private_key_configured,
            "Password Configured": item.password_configured,
            "Public Key Configured": item.public_key_configured,
            "Additional Settings": _additional_settings(item),
        }

def _av_settings_rows(context: _ExcelContext, headers: Sequence[str]):
    return _model_rows(context, context.config.security.antivirus_settings, headers,
                       {"VDOM": "vdom", "Machine Learning Detection": "machine_learning_detection", "Grayware": "grayware", "Unset Fields": "unset_fields"})

def _av_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.security.antivirus_profiles, headers,
        {"Name": "name", "Feature Set": "feature_set", "Inspection Mode": "inspection_mode", "Scan Mode": "scan_mode", "All External Blocklists": "external_blocklist_enable_all", "AV Virus Log": "av_virus_log", "AV Block Log": "av_block_log", "Extended Log": "extended_log", "Comments": "comment", "VDOM": "vdom", "Protocols": "protocols"},
        domains=("antivirus_profile",),
    )

def _protocol_options_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(context, context.config.security.protocol_options_profiles, headers,
                       {"Name": "name", "VDOM": "vdom", "Comments": "comment", "Protocols": "protocols"},
                       domains=("protocol_options",))

def _webfilter_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.security.web_filter_profiles, headers,
        {"Name": "name", "Feature Set": "feature_set", "Inspection Mode": "inspection_mode", "URL Filter Table": "urlfilter_table", "Log All URL": "log_all_url", "Extended Log": "extended_log", "Safe Search": "safe_search", "FortiGuard Options": lambda item: item.ftgd_wf.options if item.ftgd_wf else item.ftgd_options, "FortiGuard Overrides": lambda item: item.ftgd_wf.overrides if item.ftgd_wf else item.ftgd_ovrd, "Exempt Quota": lambda item: item.ftgd_wf.exempt_quota if item.ftgd_wf else None, "Rate CRL URLs": lambda item: item.ftgd_wf.rate_crl_urls if item.ftgd_wf else None, "Rate CSS URLs": lambda item: item.ftgd_wf.rate_css_urls if item.ftgd_wf else None, "Rate Image URLs": lambda item: item.ftgd_wf.rate_image_urls if item.ftgd_wf else None, "Rate JavaScript URLs": lambda item: item.ftgd_wf.rate_javascript_urls if item.ftgd_wf else None, "Comments": "comment", "VDOM": "vdom", "Override Settings": lambda item: item.override_settings.model_dump(mode="json") if item.override_settings else None, "Web Settings": lambda item: item.web_settings.model_dump(mode="json") if item.web_settings else None},
        domains=("webfilter_profile",),
    )

def _dnsfilter_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    rows = list(_model_rows(
        context, context.config.security.dns_filter_profiles, headers,
        {"Name": "name", "Block Action": "block_action", "Redirect Portal": "redirect_portal", "Block Botnet": "block_botnet", "Safe Search": "safe_search", "Log All Domain": "log_all_domain", "Domain Filter Table": "domain_filter_table",
         "FortiGuard Options": "ftgd_options",
         "Domain Settings": lambda item: item.domain_filter.model_dump(mode="json") if item.domain_filter else None,
         "FortiGuard Settings": lambda item: item.ftgd_dns.model_dump(mode="json") if item.ftgd_dns else None, "Comments": "comment", "VDOM": "vdom"},
        domains=("dnsfilter_profile",),
    ))
    profiles = iter(context.config.security.dns_filter_profiles)
    tables = index_dns_domain_filter_tables(context.config) if rows else {}
    for row in rows:
        profile = next(profiles)
        status, table = resolve_dns_domain_filter_table(context.config, vdom=profile.vdom or "root", table_id=profile.domain_filter_table, tables=tables)
        row["Domain Filter Table Name"] = table.name if table is not None else None
        row["Domain Filter Table Resolution"] = status
    return rows

def _application_list_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.security.application_lists, headers,
        {"Name": "name", "Other Application Action": "other_application_action", "Other Application Log": "other_application_log", "Unknown Application Action": "unknown_application_action", "Deep App Inspection": "deep_app_inspection", "Extended Log": "extended_log", "Entry Count": lambda item: len(item.entries), "Comments": "comment", "VDOM": "vdom"},
        domains=("application_list",),
    )

def _file_filter_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.security.file_filter_profiles, headers,
        {"Name": "name", "Feature Set": "feature_set", "Log": "log", "Extended Log": "extended_log", "Scan Archive Contents": "scan_archive_contents", "Rule Count": lambda item: len(item.rules), "Comments": "comment", "VDOM": "vdom"},
        domains=("file_filter_profile",),
    )

def _emailfilter_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.security.email_filter_profiles, headers,
        {"Name": "name", "Feature Set": "feature_set", "Spam Filtering": "spam_filtering", "Spam Log": "spam_log", "External": "external", "Comments": "comment", "VDOM": "vdom"},
        domains=("emailfilter_profile",),
    )

def _voip_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.security.voip_profiles, headers,
        {"Name": "name", "Feature Set": "feature_set", "SIP Status": "sip_status", "SIP RTP": "sip_rtp", "SIP Strict Register": "sip_strict_register", "SIP Invite Rate": "sip_invite_rate", "SIP Register Rate": "sip_register_rate", "Comments": "comment", "VDOM": "vdom", "SIP Settings": "sip"},
        domains=("voip_profile",),
    )

def _waf_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.security.waf_profiles, headers,
        {"Name": "name", "Extended Log": "extended_log", "External": "external", "Replacement Message Group": "replacemsg_group", "Comments": "comment", "VDOM": "vdom", "Child Settings": "children"},
        domains=("waf_profile",),
    )

def _ssl_ssh_profile_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.security.ssl_ssh_profiles, headers,
        {"Name": "name", "CA Name": "caname", "Server Cert Mode": "server_cert_mode", "Server Cert": "server_cert", "Use SSL Server": "use_ssl_server", "Supported ALPN": "supported_alpn", "Comments": "comment", "VDOM": "vdom"},
        domains=("ssl_ssh_profile",),
    )

def _dns_domain_filter_table_rows(context, headers):
    return [{"ID": table.id, "Name": table.name, "VDOM": table.vdom, "Comments": table.comment, "Entry Count": len(table.entries), "Additional Settings": table.raw_extra} for table in context.config.security.dns_domain_filter_tables]

def _dns_domain_filter_entry_rows(context, headers):
    return [{"Table ID": table.id, "Entry ID": entry.id, "Domain": entry.domain, "Match Type": entry.type, "Action": entry.action, "Status": entry.status, "VDOM": table.vdom, "Additional Settings": entry.raw_extra} for table in context.config.security.dns_domain_filter_tables for entry in table.entries]

def _ssl_ssh_protocol_rows(context, headers):
    return [{"Profile": profile.name, "Protocol": item.protocol, "Status": item.status, "Ports": item.ports, "Client Certificate": item.client_certificate, "Unsupported SSL Cipher": item.unsupported_ssl_cipher, "Unsupported SSL Negotiation": item.unsupported_ssl_negotiation, "Unsupported SSL Version": item.unsupported_ssl_version, "VDOM": profile.vdom} for profile in context.config.security.ssl_ssh_profiles for item in profile.protocols]

def _ssl_ssh_exemption_rows(context, headers):
    index = context.derived.references
    rows = []
    for profile in context.config.security.ssl_ssh_profiles:
        for item in profile.exemptions:
            statuses = []
            if item.type in {"address", "address6"}:
                kind = ReferenceKind.ADDRESS if item.type == "address" else ReferenceKind.ADDRESS6
                target = item.address if item.type == "address" else item.address6
                statuses = [resolve_scoped_reference(index, kind=kind, vdom=profile.vdom or "root", name=target)[0]] if target else []
            rows.append({"Profile": profile.name, "ID": item.id, "Type": item.type, "Address": item.address or item.address6, "Address Resolution": statuses, "Wildcard FQDN": item.wildcard_fqdn, "FortiGuard Category": item.fortiguard_category, "Status": item.status, "VDOM": profile.vdom, "Additional Settings": item.raw_extra})
    return rows

def _dlp_profile_rows(context, headers):
    return [{"Name": item.name, "VDOM": item.vdom, "Status": item.status, "Action": item.action, "Comments": item.comment, "Rule Count": len(item.children), "Summary Protocols": item.summary_proto, "Source Fields": item.values} for item in context.config.security.dlp_profiles]

def _dlp_rule_rows(context, headers):
    return [{"Profile": item.name, "Rule ID": child.id, "VDOM": item.vdom, "Status": child.status, "Action": child.action,
             "Protocols": child.protocol, "Filter By": child.filter_by, "Type": child.type, "Severity": child.severity,
             "File Size": child.file_size, "Sensors": child.sensor, "Source Path": child.source_path, "Source Values": child.values} for item in context.config.security.dlp_profiles for child in item.children]

def _dlp_dependency_rows(context, headers):
    rows = []
    for item in context.config.security.dlp_dependencies:
        rows.append({"Type": item.source_path, "Name": item.name, "ID": item.id, "VDOM": item.vdom, "Status": item.status, "Action": item.action, "Source Path": item.source_path, "Source Values": item.values})
        rows.extend({"Type": child.source_path, "Name": child.name, "ID": child.id, "VDOM": item.vdom, "Status": child.status, "Action": child.action, "Source Path": child.source_path, "Source Values": child.values, "Parent": item.name} for child in item.children)
    return rows

def _proxy_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.firewall.proxy_policies, headers,
        {"Policy ID": "policy_id", "Name": "name", "Proxy Type": "proxy", "Status": "status", "Source Interface": "srcintf", "Destination Interface": "dstintf", "Source Addresses": "srcaddr", "Destination Addresses": "dstaddr", "Services": "service", "Action": "action", "Schedule": "schedule", "Profile Group": "profile_group", "Web Filter": "webfilter_profile", "AV Profile": "av_profile", "SSL/SSH Profile": "ssl_ssh_profile", "Comments": "comments", "VDOM": "vdom", "Address Resolution": lambda item: resolve_proxy_address_refs(context.derived.references, item)},
        domains=("proxy_policy",),
    )

def _auth_policy_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    return _model_rows(
        context, context.config.identity.auth_policies, headers,
        {"Policy ID": "policy_id", "Name": "name", "Status": "status", "Source Interface": "srcintf", "Source Addresses": "srcaddr", "Destination Addresses": "dstaddr", "Services": "service", "Users": "users", "User Groups": "groups", "Active Auth Method": "active_auth_method", "SSO Auth Method": "sso_auth_method", "Comments": "comments", "VDOM": "vdom"},
        domains=("auth_policy",),
    )
