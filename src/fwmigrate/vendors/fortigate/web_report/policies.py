"""Policy, NAT, shaping, and DoS web report builders for FortiGate."""

from __future__ import annotations

from typing import Any

from fwmigrate.source_reporting.cell_values import match_conditions_text, reported_text

from fwmigrate.source_reporting.address_presentation import address_object_id
from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
from ..derived import DerivedViews
from ..model.config import FortiGateConfig
from ..relationships.references import ReferenceKind
from ..relationships.references.internet_service import resolve_internet_service_name
from ..relationships.references.resolver import resolve_scoped_reference
from ..relationships.references.rules.firewall import resolve_proxy_address_refs
from ..reporting.firewall import policy_decision, policy_positions
from ..reporting.nat import policy_nat_entries, policy_nat_review
from ..transform.nat import nat_modes
from ..validation.index import ValidationIssueIndex
from .shared import _messages, _review, _source_details, _source_rows


_POLICY_DETAIL_FIELDS = (
    "srcaddr_negate", "dstaddr_negate", "service_negate", "groups", "users", "fsso", "fsso_groups",
    "fsso_agent_for_ntlm", "logtraffic", "comments",
    "utm_status", "inspection_mode", "profile_type", "profile_group", "av_profile", "ips_sensor",
    "webfilter_profile", "dnsfilter_profile", "application_list", "ssl_ssh_profile", "vpntunnel",
    "casb_profile", "icap_profile", "virtual_patch_profile",
    "nat64", "nat46", "natinbound", "natoutbound", "natip", "ippool", "poolname", "poolname6",
    "dlp_profile", "match_vip", "match_vip_only", "traffic_shaper", "traffic_shaper_reverse", "ztna_status",
    "timeout_send_rst", "auto_asic_offload", "np_acceleration", "session_ttl", "ztna_ems_tag", "per_ip_shaper",
    "fixedport", "port_preserve", "internet_service", "internet_service_name", "internet_service_group",
    "internet_service_custom", "internet_service_src", "internet_service_src_name",
    "internet_service_src_group", "internet_service_src_custom",
)


def _match_conditions(row: dict[str, Any]) -> str | None:
    """Summarize reported non-core selectors, not inferred policy behavior."""
    conditions = []

    text = reported_text

    def add(label, value):
        conditions.append((label, value))

    def active(value):
        return text(value).lower() not in {"", "disable", "disabled", "off", "no", "false", "0", "none"}

    for key, label in (
        ("users", "Users"), ("groups", "Groups"), ("fsso_groups", "FSSO groups"),
        ("source_addresses_ipv6", "Source IPv6"), ("destination_addresses_ipv6", "Destination IPv6"),
        ("ztna_ems_tag", "ZTNA tags"), ("vpntunnel", "IPsec tunnel"),
    ):
        add(label, row.get(key))
    if text(row.get("schedule")).lower() not in {"", "always"}:
        add("Schedule", row.get("schedule"))
    for key, label in (
        ("srcaddr_negate", "Source negate"), ("dstaddr_negate", "Destination negate"),
        ("service_negate", "Service negate"), ("source_address_negate_ipv6", "Source IPv6 negate"),
        ("destination_address_negate_ipv6", "Destination IPv6 negate"),
        ("match_vip_only", "Match VIP only"), ("ztna_status", "ZTNA"), ("fsso", "FSSO"),
    ):
        if active(row.get(key)):
            add(label, row[key])
    add("Match VIP", row.get("match_vip"))

    # Named selectors remain optional columns. An unreported mode is not
    # treated as enabled; a disabled mode does not advertise stale selectors.
    for mode, label in (("internet_service", "Destination ISDB"), ("internet_service_src", "Source ISDB")):
        state = text(row.get(mode))
        selectors = [
            (suffix, text(row.get(f"{mode}_{suffix}")))
            for suffix in ("name", "id", "group", "custom")
        ]
        selectors = [(suffix, value) for suffix, value in selectors if value]
        if not active(state) and (state or not selectors):
            continue
        evidence = "; ".join(f"{suffix}: {value}" for suffix, value in selectors)
        add(label, f"{state or 'mode not reported'}" + (f"; {evidence}" if evidence else "; selector not reported"))
    return match_conditions_text(conditions)


def build_firewall_policy_rows(
    config: FortiGateConfig,
    derived: DerivedViews,
    issue_index: ValidationIssueIndex,
    *,
    nat_data: tuple[Any, dict[tuple[str, Any], Any]] | None = None,
) -> list[dict[str, Any]]:
    """Build presentation rows for FortiGate firewall policies."""
    nat_counts, nat = nat_data if nat_data is not None else policy_nat_entries(config, derived)
    policies: list[dict[str, Any]] = []
    policy_details = _source_rows(config.firewall.firewall_policies, _POLICY_DETAIL_FIELDS)
    references = derived.references
    modes = (derived.transformation_context.nat_modes
             if derived.transformation_context is not None else nat_modes(config, derived.effective_values))
    for (item, position), row in zip(policy_positions(config.firewall.firewall_policies), policy_details):
        scope = item.vdom or "root"
        row["rule_order"] = position
        key = (item.vdom, item.policy_id)
        nat_items = nat.get(key, ())
        service_catalog = []
        for direction, names, enabled in (
            ("Destination", item.internet_service_name or (), item.internet_service),
            ("Source", item.internet_service_src_name or (), item.internet_service_src),
        ):
            for name in names:
                resolution, target = resolve_internet_service_name(references, vdom=item.vdom, name=name)
                service_catalog.append(
                    {
                        "direction": direction,
                        "name": name,
                        "enabled": enabled,
                        "internet_service_id": target.internet_service_id if target else None,
                        "resolution_status": resolution,
                    }
                )
        row["policy_id"] = item.policy_id
        row["object_id"] = address_object_id(("fortigate", item.vdom, "firewall policy", item.policy_id, 0))
        row["name"] = item.name
        row["source_name"] = item.name
        row["vdom"] = item.vdom
        row["source_interfaces"] = list(item.srcintf) if item.srcintf is not None else None
        row["destination_interfaces"] = list(item.dstintf) if item.dstintf is not None else None
        row["source_addresses"] = list(item.srcaddr) if item.srcaddr is not None else None
        row["destination_addresses"] = list(item.dstaddr) if item.dstaddr is not None else None
        row["source_addresses_ipv6"] = list(item.srcaddr6) if item.srcaddr6 is not None else None
        row["destination_addresses_ipv6"] = list(item.dstaddr6) if item.dstaddr6 is not None else None
        row["source_address_negate_ipv6"] = item.srcaddr6_negate
        row["destination_address_negate_ipv6"] = item.dstaddr6_negate
        row["services"] = list(item.service) if item.service is not None else None
        row["schedule"] = item.schedule
        row["profile_protocol_options"] = item.profile_protocol_options
        row["per_ip_shaper"] = item.per_ip_shaper
        row["action"] = item.action
        row.update(policy_decision(item, derived.effective_values))
        row["nat"] = item.nat
        row["nat_mode"] = modes.get(scope, "Unverified")
        row["status"] = item.status
        row["snat_type_display"] = "; ".join(n.translation_type for n in nat_items) if nat_counts[key] == 1 and item.policy_id is not None else "Unresolved"
        row["internet_service_catalog"] = service_catalog
        row["match_conditions"] = _match_conditions(row)
        row["review"] = _review(
            policy_nat_review(key, nat_counts, nat_items),
            _messages(
                issue_index,
                vdom=item.vdom,
                names=(item.policy_id, item.name),
                domains=("policy", "nat"),
            ),
        )
        policies.append(row)
    return policies


def build_proxy_policy_rows(config: FortiGateConfig, derived: DerivedViews) -> list[dict[str, Any]]:
    return [
        {**_source_details(item), "object_id": fortigate_owner_id("proxy_policies", item, i),
         "address_resolution": resolve_proxy_address_refs(derived.references, item)}
        for i, item in enumerate(config.firewall.proxy_policies)
    ]


def build_policy_sections(
    config: FortiGateConfig,
    derived: DerivedViews,
    issue_index: ValidationIssueIndex,
    *,
    defer_details: bool = False,
    nat_data: tuple[Any, Any] | None = None,
) -> dict[str, Any]:
    """Build policy, security policy, NAT, shaping, DoS, and proxy policy sections."""
    nat_data = nat_data if nat_data is not None else policy_nat_entries(config, derived)
    nat_counts, _ = nat_data
    policies = [] if defer_details else build_firewall_policy_rows(config, derived, issue_index, nat_data=nat_data)

    security_policies = [
        {
            "policy_id": item.policy_id,
            "vdom": item.vdom,
            "action": item.action,
            "app_category": list(item.app_category),
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.policy_id,), domains=("security_policy",))),
        }
        for item in config.firewall.security_policies
    ]
    protocol_options = [
        {
            "name": item.name,
            "vdom": item.vdom,
            "comment": item.comment,
            "protocols": _source_details(item.protocols),
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("protocol_options",))),
        }
        for item in config.security.protocol_options_profiles
    ]
    per_ip_shapers = [
        {
            "name": item.name,
            "vdom": item.vdom,
            "max_bandwidth": item.max_bandwidth,
            "bandwidth_unit": item.bandwidth_unit,
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("per_ip_shaper",))),
        }
        for item in config.network.per_ip_shapers
    ]
    nat_policy_status = {
        (policy.vdom, policy.policy_id): policy.status
        for policy in config.firewall.firewall_policies
        if policy.policy_id is not None and nat_counts[(policy.vdom, policy.policy_id)] == 1
    }
    nat_rows = [
        {
            "vdom": item.vdom,
            "policy_id": item.policy_id,
            "policy_name": item.policy_name,
            "translation_type": item.translation_type,
            "pool_names": list(item.pool_names),
            "translated_addresses": list(item.translated_addresses),
            "egress_interfaces": list(item.egress_interfaces),
            "snat_address_display": item.source_address_display,
            "nat_applicability": item.applicability,
            "snat_type_display": {
                "interface_address": "Interface IP",
                "ip_pool": "IP Pool",
                "nat64_ip_pool": "NAT64 IP Pool",
            }.get(item.translation_type, item.translation_type),
            "snat_pool_display": ", ".join(item.pool_names) or (
                "—" if item.translation_type == "interface_address" else "Not configured"
            ),
            "status": (
                nat_policy_status[(item.vdom, item.policy_id)] or "enable"
                if (item.vdom, item.policy_id) in nat_policy_status else "Unverified"
            ),
            "review": _review(
                item.issues,
                policy_nat_review((item.vdom, item.policy_id), nat_counts, ())
                if item.policy_id is None or nat_counts[(item.vdom, item.policy_id)] != 1
                else (),
            ),
        }
        for item in derived.nat
    ]
    nac_policies = [
        {
            **_source_details(item),
            "review": _review(_messages(issue_index, vdom=item.vdom, names=(item.name,), domains=("nac_policy",))),
        }
        for item in config.identity.nac_policies
    ]

    internet_service_rows = []
    seen_services = set()
    for policy in config.firewall.firewall_policies:
        for _direction, names in (
            ("Destination", policy.internet_service_name or ()),
            ("Source", policy.internet_service_src_name or ()),
        ):
            for name in names:
                key = (policy.vdom, name)
                if key in seen_services:
                    continue
                seen_services.add(key)
                status, target = resolve_internet_service_name(derived.references, vdom=policy.vdom, name=name)
                internet_service_rows.append(
                    {
                        "name": name,
                        "vdom": policy.vdom,
                        "internet_service_id": target.internet_service_id if target else None,
                        "resolution_status": status,
                    }
                )

    shaping_rows = _source_rows(
        config.network.shaping_policies,
        (
            "policy_id", "order", "vdom", "status", "srcintf", "dstintf", "srcaddr", "dstaddr",
            "service", "schedule", "traffic_shaper", "traffic_shaper_reverse", "per_ip_shaper",
        ),
    )
    for row, policy in zip(shaping_rows, config.network.shaping_policies):
        related = (
            ("forward", ReferenceKind.TRAFFIC_SHAPER, policy.traffic_shaper),
            ("reverse", ReferenceKind.TRAFFIC_SHAPER, policy.traffic_shaper_reverse),
            ("per_ip", ReferenceKind.PER_IP_SHAPER, policy.per_ip_shaper),
        )
        ref_status = []
        for label, kind, name in related:
            status, target = resolve_scoped_reference(derived.references, kind=kind, vdom=policy.vdom, name=name)
            if name:
                ref_status.append(f"{label}: {name} ({status})")
            if label == "per_ip":
                row["per_ip_max_bandwidth"] = target.max_bandwidth if target else None
                row["per_ip_bandwidth_unit"] = target.bandwidth_unit if target else None
            else:
                row[f"{label}_guaranteed_bandwidth"] = target.guaranteed_bandwidth if target else None
                row[f"{label}_maximum_bandwidth"] = target.maximum_bandwidth if target else None
                row[f"{label}_bandwidth_unit"] = target.bandwidth_unit if target else None
        row["reference_status"] = "; ".join(ref_status) or "No shaper references"

    return {
        "policies": policies,
        "central_snat": [
            {**item.model_dump(mode="json", exclude={"raw_extra"}),
             "object_id": fortigate_owner_id("central_snat", item, i),
             "source_order": i + 1,
             "nat_applicability": derived.central_nat[i].applicability,
             "translation_type": derived.central_nat[i].translation_type,
             "review": _review(derived.central_nat[i].issues)}
            for i, item in enumerate(config.nat.central_snat_rules)
        ],
        "security_policies": security_policies,
        "protocol_options": protocol_options,
        "per_ip_shapers": per_ip_shapers,
        "nat": nat_rows,
        "nac_policies": nac_policies,
        "dos_policies": _source_rows(
            config.firewall.dos_policies,
            ("policy_id", "vdom", "status", "interface", "srcaddr", "dstaddr", "service", "anomalies"),
        ),
        "shaping_policies": shaping_rows,
        "internet_service_names": internet_service_rows,
        "dos_policy_anomalies": [
            {
                "policy_id": policy.policy_id,
                "policy_status": policy.status,
                "anomaly": anomaly.name if anomaly else None,
                "anomaly_status": anomaly.status if anomaly else None,
                "threshold": anomaly.threshold if anomaly else None,
                "action": anomaly.action if anomaly else None,
                "action_review": (
                    "Explicit block"
                    if anomaly and anomaly.action and anomaly.action.lower() == "block" and "action" in anomaly.explicit_fields
                    else None
                ),
                "log": anomaly.log if anomaly else None,
                "log_packet": anomaly.log_packet if anomaly else None,
                "vdom": policy.vdom,
            }
            for policy in config.firewall.dos_policies
            for anomaly in (policy.anomalies or (None,))
        ],
        "proxy_policies": [] if defer_details else build_proxy_policy_rows(config, derived),
        "auth_policies": [_source_details(item) for item in config.identity.auth_policies],
        "multicast_policies": [
            {
                **_source_details(item),
                "srcaddr_resolution": list(
                    derived.multicast_policy_references.get((item.vdom or "root", item.policy_id), {}).get("srcaddr", ())
                ),
                "dstaddr_resolution": list(
                    derived.multicast_policy_references.get((item.vdom or "root", item.policy_id), {}).get("dstaddr", ())
                ),
            }
            for item in config.firewall.multicast_policies
        ],
        "local_in_policies": [{**_source_details(item), "object_id": fortigate_owner_id("local_in_policies", item, i)} for i, item in enumerate(config.firewall.local_in_policies)],
    }
