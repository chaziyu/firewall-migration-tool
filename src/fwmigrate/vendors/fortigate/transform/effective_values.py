"""Version-verified effective values, separate from explicit FortiGate state."""
from dataclasses import dataclass
from typing import Any

from fwmigrate.vendors.fortigate.transform.address_families import (
    ipv4_dhcp_servers,
    ipv4_ip_pools,
    ipv4_vips,
)
from .policies import effective_policy_action
from ..relationships.references.models import owned_vdom


@dataclass(frozen=True, slots=True)
class FGEffectiveValue:
    vdom: str
    kind: str
    name: str
    field: str
    value: str | int | bool | tuple[str, ...] | tuple[int, ...]
    version: str
    reference: str
    origin: str = 'FORTIOS_DEFAULT'


_VERSION_REFERENCES = {
    '7.2.13': (
        'https://docs2.fortinet.com/document/fortigate/7.2.13/cli-reference/333889629/config-firewall-policy',
        'https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/9b85aed5-fafc-11f0-8b43-d2943efe5b2f/FortiOS-7.2.13-CLI_Reference.pdf',
    ),
    '7.4.6': (
        'https://docs.fortinet.com/document/fortigate/7.4.6/cli-reference/333889629/config-firewall-policy',
        'docs/references/vendor/fortigate.md',
    ),
}


# Both supported firmware releases use the documented 7.2/7.4 VDOM defaults.
# Keep this evidence separate from explicitly extracted settings.
_NAT_SETTINGS_REFERENCES = {
    '7.2.13': 'https://docs.fortinet.com/document/fortigate/7.2.1/cli-reference/20620/config-system-settings',
    '7.4.6': 'https://docs.fortinet.com/document/fortigate/7.4.8/cli-reference/130421147/config-system-settings',
}

# Defaults from the 7.4.6 CLI reference, pages 1900–1952. A version
# header alone does not establish that an omitted field was absent on-device.
_VPN_REFERENCE = ("https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/"
                  "cb8d6b09-b8b3-11ef-9411-ae1fcf29f169/FortiOS-7.4.6-CLI_Reference.pdf")
_VPN_REFERENCES = {
    '7.4.6': _VPN_REFERENCE,
    '7.2.13': ("https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/"
               "9b85aed5-fafc-11f0-8b43-d2943efe5b2f/FortiOS-7.2.13-CLI_Reference.pdf"),
}
_VPN_DEFAULTS = {
    '7.2.13': {
        'ipsec_phase1': {
            'type': 'static', 'ip_version': '4', 'ike_version': '1', 'mode': 'main',
            'authmethod': 'psk', 'keylife': 86400, 'dhgrp': (14,), 'mode_cfg': 'disable',
            'eap': 'disable', 'xauthtype': 'disable', 'transport': 'udp',
            'nattraversal': 'enable', 'dpd': 'on-demand', 'passive_mode': 'disable',
            'fragmentation': 'enable', 'network_overlay': 'disable', 'ppk': 'disable',
            'rekey': 'enable', 'add_route': 'disable',
        },
        'ipsec_phase2': {
            'pfs': 'enable', 'dhgrp': (14,), 'keylife_type': 'seconds',
            'keylifeseconds': 43200, 'encapsulation': 'tunnel-mode',
            'src_addr_type': 'subnet', 'dst_addr_type': 'subnet',
            'src_subnet': '0.0.0.0 0.0.0.0', 'dst_subnet': '0.0.0.0 0.0.0.0',
            'protocol': 0, 'src_port': 0, 'dst_port': 0, 'replay': 'enable',
            'auto_negotiate': 'disable', 'keepalive': 'disable', 'add_route': 'phase1',
        },
    },
    '7.4.6': {
        'ipsec_phase1': {
            'type': 'static', 'ip_version': '4', 'ike_version': '1', 'mode': 'main', 'authmethod': 'psk',
            'local_gw': '0.0.0.0',  # 7.4.6 CLI reference: automatic local endpoint
            'keylife': 86400, 'dhgrp': (14,), 'mode_cfg': 'disable', 'eap': 'disable',
            'xauthtype': 'disable', 'transport': 'udp', 'nattraversal': 'enable',
            'dpd': 'on-demand', 'dpd_retrycount': 3, 'passive_mode': 'disable',
            'fragmentation': 'enable', 'network_overlay': 'disable', 'ppk': 'disable',
            'rekey': 'enable', 'add_route': 'disable',
        },
        'ipsec_phase2': {
            'pfs': 'enable', 'dhgrp': (14,), 'keylife_type': 'seconds',
            'keylifeseconds': 43200, 'encapsulation': 'tunnel-mode',
            'src_addr_type': 'subnet', 'dst_addr_type': 'subnet',
            'src_subnet': '0.0.0.0 0.0.0.0', 'dst_subnet': '0.0.0.0 0.0.0.0',
            'protocol': 0, 'src_port': 0, 'dst_port': 0, 'replay': 'enable',
            'auto_negotiate': 'disable', 'keepalive': 'disable', 'add_route': 'phase1',
        },
    },
}


def _can_infer(record, field):
    """Only infer a default for genuinely absent, scoped source evidence."""
    if owned_vdom(record) is None or getattr(record, field, None) is not None:
        return False
    normalized = field.replace("-", "_")
    evidence = {key.replace("-", "_") for key in (*record.explicit_fields, *record.unset_fields, *record.raw_extra)}
    return not any(key == normalized or key.endswith("_" + normalized) for key in evidence)


def resolve_vpn_field(record, kind, field, version, *, complete_source=False):
    """Resolve a VPN field without replacing malformed or incomplete evidence."""
    scope = owned_vdom(record)
    if scope is None:
        return None
    value = getattr(record, field, None)
    source_key = field.replace("_", "-")
    explicit = field in record.explicit_fields or source_key in record.explicit_fields
    extra_keys = {key.replace("-", "_") for key in record.raw_extra}
    if record.is_unset(field) or {f"unparsed_{field}", f"unsupported_append_{field}"} & extra_keys:
        return None
    if field in extra_keys and not explicit and (value is None or value == []):
        return None
    if explicit or value is not None and value != []:
        return FGEffectiveValue(scope, kind, record.name, field,
                                tuple(value) if isinstance(value, list) else value,
                                version or '', '', 'EXPLICIT') if value is not None else None
    if not complete_source:
        return None
    default = _VPN_DEFAULTS.get(version, {}).get(kind, {}).get(field)
    if default is None:
        return None
    return FGEffectiveValue(scope, kind, record.name, field,
                            default, version, _VPN_REFERENCES[version])


def derive_effective_values(config, source_metadata=None):
    version = getattr(source_metadata, 'fortios_version', None)
    refs = _VERSION_REFERENCES.get(version)
    if refs is None:
        return ()
    policy_reference, vip_reference = refs
    result = [FGEffectiveValue(owned_vdom(item), 'policy', str(item.policy_id), 'action',
        effective_policy_action(item.action), version, policy_reference)
        for item in config.firewall.firewall_policies if _can_infer(item, "action")]
    result.extend(FGEffectiveValue(owned_vdom(item), 'vip', item.name, 'type', 'static-nat',
        version, vip_reference) for item in ipv4_vips(config) if _can_infer(item, "type"))
    for item in config.objects.addresses:
        if item.address_family != 'ipv4':
            continue
        if _can_infer(item, "type"):
            result.append(FGEffectiveValue(owned_vdom(item), 'address', item.name, 'type', 'ipmask',
                version, vip_reference + '#page=355'))
        if item.type in {None, 'ipmask'} and _can_infer(item, 'subnet'):
            result.append(FGEffectiveValue(owned_vdom(item), 'address', item.name, 'subnet', '0.0.0.0 0.0.0.0',
                version, vip_reference + '#page=354'))
    for kind, items, defaults in (
        ('ip_pool', ipv4_ip_pools(config), (('type', 'overload', 403),)),
        ('vip', ipv4_vips(config), (('protocol', 'tcp', 572),)),
        ('policy', config.firewall.firewall_policies, (('nat', 'disable', 435), ('status', 'enable', 441),
            ('srcaddr_negate', 'disable', 440), ('dstaddr_negate', 'disable', 428),
            ('service_negate', 'disable', 440), ('utm_status', 'disable', 442),
            ('logtraffic', 'utm', 434))),
        ('interface', config.network.interfaces, (('mode', 'static', 1405), ('status', 'up', 1414))),
        ('static_route', config.routing.static_routes, (('status', 'enable', 1013), ('distance', 10, 1012),
            ('dst', '0.0.0.0 0.0.0.0', 1012), ('priority', 1, 1013))),
        ('service', tuple(item for item in config.objects.services if item.protocol == 'IP'), (('protocol_number', 0, 504),)),
        ('dhcp_server', ipv4_dhcp_servers(config), (('status', 'enable', 1238), ('server_type', 'regular', 1238),
            ('ip_mode', 'range', 1237), ('dns_service', 'specify', 1236), ('lease_time', 604800, 1237))),
    ):
        for item in items:
            name = (item.policy_id if kind == 'policy' else item.id if kind == 'dhcp_server'
                    else item.seq_num if kind == 'static_route' else item.name)
            for field, value, page in defaults:
                if _can_infer(item, field):
                    result.append(FGEffectiveValue(owned_vdom(item), kind, str(name), field, value,
                        version, vip_reference + f'#page={page}'))
    vpn_reference = ("https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/"
        "cb8d6b09-b8b3-11ef-9411-ae1fcf29f169/FortiOS-7.4.6-CLI_Reference.pdf")
    if version == '7.4.6':
        for item in config.vpn.ipsec_phase1:
            for field, value, page in (('keylife', 86400, 1933), ('ike_version', '1', 1903)):
                if _can_infer(item, field):
                    result.append(FGEffectiveValue(owned_vdom(item), 'ipsec_phase1', item.name,
                        field, value, version, vpn_reference + f'#page={page}'))
    # Keep version-specific defaults separate from explicit source settings.
    for item in config.vpn.ipsec_phase2:
        for field, value in (('pfs', 'enable'), ('keylifeseconds', 43200)):
            if _can_infer(item, field):
                result.append(FGEffectiveValue(owned_vdom(item), 'ipsec_phase2', item.name, field,
                    value, version, (vpn_reference + '#page=1948' if version == '7.4.6'
                                     else vip_reference + '#page=1939')))
        if version == '7.4.6' and not item.dhgrp and _can_infer(item, 'dhgrp'):
            result.append(FGEffectiveValue(owned_vdom(item), 'ipsec_phase2', item.name, 'dhgrp',
                14, version, vpn_reference + '#page=1946'))
    # A settings block must be present and unambiguous in this VDOM. A
    # version header alone does not establish settings for a partial backup.
    settings_by_scope = {}
    for item in config.system.system_settings:
        if (owner := owned_vdom(item)) is not None:
            settings_by_scope.setdefault(owner, []).append(item)
    reference = _NAT_SETTINGS_REFERENCES.get(version)
    if reference:
        for scope, settings in settings_by_scope.items():
            if len(settings) != 1:
                continue
            item = settings[0]
            for field, value in (('ngfw_mode', 'profile-based'), ('central_nat', 'disable')):
                if _can_infer(item, field):
                    result.append(FGEffectiveValue(scope, 'system_settings', scope, field, value, version, reference))
    return tuple(item for item in result if item.vdom is not None)


_INDEX: tuple[Any, dict[tuple[Any, str, str, str], Any]] | None = None


def _get_index(values: Any) -> dict[tuple[Any, str, str, str], Any]:
    global _INDEX
    if _INDEX is None or _INDEX[0] is not values:
        index: dict[tuple[Any, str, str, str], str | int] = {}
        for item in values:
            key = (item.vdom, item.kind, item.name, item.field)
            index[key] = item.value if key not in index else None
        _INDEX = (values, index)
    return _INDEX[1]


def effective_value(derived, vdom, kind, name, field):
    values = getattr(derived, 'effective_values', ())
    if not values:
        return None
    if vdom is None:
        return None
    return _get_index(values).get((vdom, kind, str(name), field))
