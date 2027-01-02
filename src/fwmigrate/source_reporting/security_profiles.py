"""Read-only projections over vendor-resolved security profile assignments."""

from collections import Counter, defaultdict

from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at

from .address_presentation import address_object_id
from .object_relationships import fortigate_owner_id, pan_scope_key, source_identity_key

FG_FIELDS = {
    "profile_group": "profile_groups", "ips_sensor": "ips_sensors",
    "av_profile": "antivirus_profiles", "webfilter_profile": "webfilter_profiles",
    "dnsfilter_profile": "dnsfilter_profiles", "application_list": "application_lists",
    "ssl_ssh_profile": "ssl_ssh_profiles", "file_filter_profile": "file_filter_profiles",
    "emailfilter_profile": "emailfilter_profiles", "voip_profile": "voip_profiles",
    "waf_profile": "waf_profiles", "dlp_profile": "dlp_profiles",
}


def fortigate_profile_collection(config, section):
    """Resolve stable report section IDs to source model collections."""
    field = {
        "policies": "firewall_policies",
        "webfilter_profiles": "web_filter_profiles",
        "dnsfilter_profiles": "dns_filter_profiles",
        "emailfilter_profiles": "email_filter_profiles",
    }.get(section, section)
    return collection_at(config, (COLLECTION_DOMAINS[field], field))
PAN_FAMILIES = {
    "security-profile-group": "security_profile_groups", "vulnerability-profile": "vulnerability_profiles",
    "antivirus-profile": "antivirus_profiles", "anti-spyware-profile": "anti_spyware_profiles",
    "url-filtering-profile": "url_filtering_profiles", "wildfire-analysis-profile": "wildfire_profiles",
    "file-blocking-profile": "file_blocking_profiles", "data-filtering-profile": "data_filtering_profiles",
    "dos-protection-profile": "dos_protection_profiles", "decryption-profile": "decryption_profiles",
}
PROFILE_KEYS = {"fortigate": tuple(FG_FIELDS.values()), "palo_alto": tuple(PAN_FAMILIES.values())}
PAN_OWNERS = {"policy": "policies", "default-security-rule": "default_security_rules",
              "decryption-rule": "decryption_rules", "dos-rule": "dos_rules",
              "security-profile-group": "security_profile_groups"}


def _summary(section, item):
    result = {}
    if section == "ips_sensors":
        result["rule_entries"] = len(item.entries)
        result["signature_filters"] = sum(
            any(getattr(entry, field) for field in ("severity", "cve", "application", "os", "protocol", "location", "vuln_type"))
            for entry in item.entries
        )
    elif section == "dlp_profiles":
        rules = [child for child in item.children if child.source_path == "dlp profile rule"]
        result["rule_count"] = len(rules)
        result["configured_actions"] = list(dict.fromkeys(rule.action for rule in rules if rule.action))
    elif section == "waf_profiles":
        result["configured_sections"] = [child.source_path.removeprefix("waf profile ") for child in item.children]
    elif section == "application_lists":
        result["application_rules"] = len(item.entries)
    elif section in ("webfilter_profiles", "dnsfilter_profiles"):
        result["category_rules"] = len(item.ftgd_filters)
    elif section in ("antivirus_profiles", "ssl_ssh_profiles") and hasattr(item, "protocols"):
        result["configured_protocols"] = [p.protocol for p in item.protocols]
        if section == "ssl_ssh_profiles":
            result["inspection_summary"] = [f"{p.protocol} ({p.status})" for p in item.protocols if p.status]
    elif section == "antivirus_profiles":
        result["protocol_decoders"] = len(item.decoders) if item.decoders is not None else None
    elif section == "url_filtering_profiles":
        result["category_actions"] = [
            f"{key.removesuffix('_categories')} ({len(getattr(item, key))})"
            for key in ("allow", "alert", "block", "continue_categories", "override_categories")
            if getattr(item, key)
        ]
    elif section == "decryption_profiles":
        result["inspection_settings"] = [k.replace("_", " ") for k in (
            "ssl_forward_proxy", "ssl_inbound_proxy", "ssl_no_proxy", "ssl_protocol_settings", "ssh_proxy"
        ) if getattr(item, k)]
    elif section == "anti_spyware_profiles":
        result["dns_protection"] = [k.replace("_", " ") for k in (
            "dns_signature_lists", "dns_allow_list", "dns_threat_exceptions", "dns_sinkhole",
            "dns_security_categories", "advanced_dns_security_categories"
        ) if getattr(item, k)]
    if getattr(item, "rules", None) is not None and section != "vulnerability_profiles":
        result["rule_count"] = len(item.rules)
        actions = [r.get("action") if isinstance(r, dict) else r.action for r in item.rules]
        result["configured_actions"] = list(dict.fromkeys(a for a in actions if isinstance(a, str) and a))
    return result


def _fg_edges(index, owners):
    from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind
    from fwmigrate.vendors.fortigate.relationships.references.resolver import resolve_scoped_reference

    fields = [(field, section, ReferenceKind[field.upper()]) for field, section in FG_FIELDS.items()]
    for owner in owners:
        for field, section, kind in fields:
            name = getattr(owner, field, None)
            if not name:
                continue
            if owner.vdom is None:
                yield owner, section, name, "Unverified", None
                continue
            status, target = resolve_scoped_reference(index, kind=kind, vdom=owner.vdom, name=name)
            yield owner, section, name, status, target


def _pan_edges(config, resolutions):
    from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
    targets = defaultdict(list)
    owners = defaultdict(list)
    for family, section in PAN_OWNERS.items():
        for item in get_panos_collection(config, "security_rules" if section == "policies" else section):
            owners[family, source_identity_key(item)].append(item)
    for section in PAN_FAMILIES.values():
        for item in get_panos_collection(config, section):
            targets[section, item.source_path, pan_scope_key(item.scope), item.name].append(item)
    for ref in resolutions:
        section = PAN_FAMILIES.get(ref.expected_family)
        if not section:
            continue
        owner_matches = owners.get((ref.owner_family, tuple(ref.owner_identity)), ())
        if len(owner_matches) != 1:
            continue
        owner = owner_matches[0]
        matches = targets.get((section, ref.target_source_path, pan_scope_key(ref.resolved_target_scope), ref.reference_name), ())
        status = ref.status.title()
        if status == "Resolved" and len(matches) != 1:
            status = "Ambiguous" if matches else "Unverified"
        yield owner, section, ref.reference_name, status, matches[0] if status == "Resolved" else None


def profile_projection(vendor, config, semantic_result, *, complete=True):
    """Index each configured edge once. Deduplicate policies across assignment paths."""
    fg = vendor == "fortigate"
    groups = "profile_groups" if fg else "security_profile_groups"
    policies = ("policies", "proxy_policies") if fg else ("policies", "default_security_rules", "decryption_rules", "dos_rules")
    rows = defaultdict(list)
    nodes = {}
    owners = []
    for section in (*PROFILE_KEYS[vendor], *policies):
        from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
        items = (fortigate_profile_collection(config, section) if fg else
                 get_panos_collection(config, "security_rules" if section == "policies" else section))
        for i, item in enumerate(items):
            scope = item.vdom if fg else pan_scope_key(item.scope)
            if section == "policies":
                identity = (vendor, scope, "firewall policy", item.policy_id, 0) if fg else (vendor, "policy", *source_identity_key(item))
            else:
                identity = (vendor, scope, section, item.name, i)
            patch = {"object_id": address_object_id(identity)}
            if section == "proxy_policies":
                patch["object_id"] = fortigate_owner_id(section, item, i)
            if section not in policies:
                summary = _summary(section, item)
                patch.update(summary)
                patch["summary_fields"] = list(summary)
            if section in policies or section == groups:
                owners.append(item)
            rows[section].append(patch)
            nodes[id(item)] = (section, item, patch, scope)

    edges = (
        _fg_edges(semantic_result.references, owners)
        if fg
        else _pan_edges(config, semantic_result.reference_resolutions)
    )
    incomplete = set()
    links = defaultdict(list)
    identity_counts = Counter(patch["object_id"] for _, _, patch, _ in nodes.values())
    for owner, section, name, status, target in edges:
        patch = nodes[id(owner)][2]
        edge = {"section": section, "name": name, "status": status}
        if status == "Resolved" and id(target) in nodes:
            target_id = nodes[id(target)][2]["object_id"]
            if identity_counts[target_id] == 1:
                edge["object_id"] = target_id
                links[id(owner)].append(id(target))
            else:
                edge["status"] = "Ambiguous"
                incomplete.add(section)
        else:
            incomplete.add(section)
        patch.setdefault("profile_dependencies", []).append(edge)

    # Reverse group membership is a direct configuration edge, independent
    # of whether any policy currently references the group.
    group_incoming = defaultdict(dict)
    for owner in owners:
        section, item, patch, scope = nodes[id(owner)]
        if section != groups:
            continue
        for member in links.get(id(owner), ()):
            group_incoming[member][id(owner)] = {
                "name": item.name, "scope": scope, "section": section,
                "object_id": patch["object_id"] if identity_counts[patch["object_id"]] == 1 else None,
                "status": "Resolved" if identity_counts[patch["object_id"]] == 1 else "Ambiguous",
            }

    incoming = defaultdict(dict)
    for owner in owners:
        section, _, patch, scope = nodes[id(owner)]
        if section == groups:
            patch["assigned_profiles"] = [edge["name"] for edge in patch.get("profile_dependencies", ())]
            continue
        if section == "dos_rules" and not patch.get("profile_dependencies"):
            incomplete.add("dos_protection_profiles")
        if not links.get(id(owner)):
            continue
        disabled = getattr(owner, "disabled", None)
        status = owner.status if fg else {"yes": "Disabled", "no": "Enabled"}.get(disabled)
        label = " · ".join(str(x) for x in (getattr(owner, "policy_id", None), owner.name) if x is not None)
        policy = {"name": label, "scope": scope, "section": section,
                  "object_id": patch["object_id"] if identity_counts[patch["object_id"]] == 1 else None,
                  "status": {"enable": "Enabled", "disable": "Disabled"}.get(status, status or "Unverified")}
        for target in links[id(owner)]:
            for key, assignment in [(target, "Direct"), *((member, "Profile Group") for member in links.get(target, ()))]:
                record = incoming[key].setdefault(id(owner), {**policy, "assignments": []})
                if assignment not in record["assignments"]:
                    record["assignments"].append(assignment)

    for key, (section, item, patch, _) in nodes.items():
        if section in policies:
            continue
        refs = list(incoming[key].values())
        verified = (complete and groups not in incomplete and section not in incomplete
                    and section != "voip_profiles" and (not fg or item.vdom is not None))
        patch["referencing_policies"] = refs
        patch["referencing_profile_groups"] = list(group_incoming[key].values())
        patch["reference_coverage"] = "Supported policy fields" if verified else "Partial"
        patch["usage_status"] = "Referenced" if refs else "No References Found" if verified else "Unverified"
        field = "rule_references" if section in ("decryption_profiles", "dos_protection_profiles") else "policy_references"
        patch[field] = len(refs) if refs or verified else "Unverified"
    return dict(rows)


def apply_projection(sections, projection):
    for section, patches in projection.items():
        if section in sections and sections[section]:
            for row, patch in zip(sections[section], patches, strict=True):
                row.update(patch)
