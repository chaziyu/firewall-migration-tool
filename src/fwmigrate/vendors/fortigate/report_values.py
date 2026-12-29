"""Read-only presentation helpers shared by FortiGate preview and Excel."""
from collections import Counter, defaultdict

from fwmigrate.source_reporting.address_presentation import project_address
from .address_semantics import classify_address
from .model.identity.endpoint import FGFCTEMSEntry
from .transform.policies import effective_policy_action
from .security.extraction import sanitize_source_attributes


def credential_presence(value: bool | None) -> str:
    return "Not explicitly configured" if value is None else "Yes" if value else "Explicitly unset"


def policy_positions(policies):
    """Actual configured sequence within each VDOM, independent of policy ID."""
    positions = defaultdict(int)
    for policy in policies:
        scope = policy.vdom or "root"
        positions[scope] += 1
        yield policy, positions[scope]


def policy_decision(policy):
    return {
        "effective_action": effective_policy_action(policy.action),
        "action_origin": "Explicit" if "action" in policy.explicit_fields else "FortiOS default",
        "effective_status": policy.status or "enable",
        "status_origin": "Explicit" if "status" in policy.explicit_fields else "FortiOS default",
    }


def address_report_records(addresses, version=None):
    """Stream the canonical address value, classification and occurrence identity."""
    occurrences = defaultdict(int)
    for item in addresses:
        section = "firewall address6" if item.address_family == "ipv6" else "firewall address"
        key = (item.vdom, section, item.name)
        occurrence = occurrences[key]
        occurrences[key] += 1
        metadata = project_address(
            vendor="fortigate",
            identity=("fortigate", item.vdom, section, item.address_family, item.name, occurrence),
            name=item.name, scope_id=item.vdom, source_section=section, source_path=None,
            source_type=item.type, configured_family=item.address_family,
            semantics=classify_address(item, fortios_version=version),
            selector_interface=item.interface, associated_interface=item.associated_interface,
        )
        # Only supply a semantic default in the displayed value. The source
        # selector and explicit field set remain unchanged.
        value = address_value(item)
        if (item.subnet is None and metadata["source_value"] is None
                and metadata["effective_vendor_type"] == "ipmask"
                and metadata["normalized_value"] == "0.0.0.0/0"
                and metadata["definition_status"] == "valid"):
            value = metadata["normalized_value"]
        yield item, value, metadata


def policy_nat_entries(config, derived):
    counts = Counter((item.vdom, item.policy_id) for item in config.firewall.firewall_policies)
    grouped = defaultdict(list)
    for item in derived.nat:
        grouped[(item.vdom, item.policy_id)].append(item)
    return counts, grouped


def policy_nat_review(key, counts, entries):
    if key[1] is None or counts[key] != 1:
        return ['Ambiguous policy identity; NAT entries were not joined.']
    reasons = [reason for item in entries for reason in item.issues]
    if len(entries) > 1:
        reasons.append('Multiple NAT modes: ' + ', '.join(item.translation_type for item in entries))
    return reasons


def address_value(item):
    selectors = {
        'geography': ('country',),
        'dynamic': ('sub-type', 'sdn', 'sdn-addr-type', 'sdn-tag', 'filter', 'clearpass-spt',
                    'fsso-group', 'obj-type', 'obj-id', 'obj-tag', 'tag-type', 'tag-detection-level',
                    'hw-model', 'hw-vendor', 'os', 'sw-version', 'organization', 'tenant',
                    'epg-name', 'policy-group', 'node-ip-only'),
        'interface-subnet': ('interface', 'subnet-name'),
        'mac': ('macaddr',),
        'route-tag': ('route-tag',),
    }
    if item.type in selectors:
        raw = sanitize_source_attributes(item.raw_extra, preserve_keys=True)
        configured = [f'{key}={raw[key]}' for key in selectors[item.type]
                      if key in raw and raw[key] not in (None, '', [], {})]
        return '; '.join(configured) if configured else f'Unknown: {item.type} selector not explicitly configured'
    values = {
        key: value for key, value in (
            ('subnet', item.subnet), ('ip6', item.ip6),
            ('iprange', f'{item.start_ip or "?"}-{item.end_ip or "?"}'
             if item.start_ip is not None or item.end_ip is not None else None),
            ('fqdn', item.fqdn), ('wildcard', item.wildcard),
            ('wildcard-fqdn', item.wildcard_fqdn),
        ) if value is not None
    }
    # FortiOS explicitly selects the representation with type. No default type
    # is supplied for absent source fields.
    selected = {'ipmask': 'subnet', 'ipprefix': 'ip6', 'iprange': 'iprange', 'fqdn': 'fqdn',
                'wildcard': 'wildcard'}.get(item.type)
    if item.type is not None and selected is None:
        return f'Unsupported address type: {item.type}'
    if selected in values:
        return values[selected]
    if selected is not None:
        return f'Unknown: {item.type} selector not explicitly configured'
    if len(values) == 1:
        return next(iter(values.values()))
    if len(values) > 1:
        return 'Ambiguous: ' + '; '.join(f'{key}={value}' for key, value in values.items())
    return None



def fctems_configuration_state(item: FGFCTEMSEntry) -> str:
    """Describe explicit connector evidence, not live registration or connectivity."""
    if item.server and item.server.strip():
        return "Server specified"
    if item.raw_extra or item.id is None:
        return "Review required"
    if item.explicit_fields or item.access_key_configured or item.name:
        return "Partial configuration"
    if item.source_has_content:
        # Unset-only or otherwise unmodeled structural evidence is not an empty slot.
        return "Review required"
    # Preserve directly constructed models with non-default values as well.
    if any(getattr(item, field) not in (None, "", [], {}, False)
           for field in type(item).model_fields
           if field not in {"id", "raw_extra", "explicit_fields", "unset_fields", "source_scope", "source_key", "source_parents", "source_has_content"}):
        return "Partial configuration"
    return "Empty slot"


def fctems_inventory_counts(items) -> dict[str, int]:
    states = Counter(fctems_configuration_state(item) for item in items)
    return {
        "source_slots": len(items),
        "empty_slots": states["Empty slot"],
        "reportable_entries": len(items) - states["Empty slot"],
        "server_specified": states["Server specified"],
        "partial_configuration": states["Partial configuration"],
        "review_required": states["Review required"],
    }


def email_alert_records(config):
    """Keep SMTP transport and alert settings separately scoped in one report section."""
    for path, name, items in (
        ("alertemail setting", "Alert Settings", config.system.email_alert_settings),
        ("system email-server", "SMTP Server", config.system.email_servers),
    ):
        for item in items:
            yield path, name, item


def replacement_message_rows(records):
    """Project customized source evidence only; empty templates stay in diagnostics."""
    for record in records:
        parts = record.source_path.split(maxsplit=3)
        if len(parts) < 3 or parts[:2] != ["system", "replacemsg"] or not record.commands:
            continue
        name = record.object_name or (parts[3].strip('"') if len(parts) > 3 else None)
        if not name:
            continue
        # Use the sanitized source inventory, not unsanitized CLI or HTML rendering.
        values = sanitize_source_attributes(record.values, preserve_keys=True)
        yield {
            "name": name, "category": parts[2], "vdom": record.vdom,
            "source_path": record.source_path, "extraction_status": "SOURCE_ONLY",
            "format": values.get("format"), "header": values.get("header"),
            "settings": values,
            "start_line_number": record.start_line_number,
            "end_line_number": record.end_line_number,
        }
