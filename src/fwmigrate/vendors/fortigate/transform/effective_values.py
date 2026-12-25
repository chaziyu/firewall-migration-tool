"""Version-verified effective values, separate from explicit FortiGate state."""
from dataclasses import dataclass
from typing import Any

from .policies import effective_policy_action


@dataclass(frozen=True, slots=True)
class FGEffectiveValue:
    vdom: str
    kind: str
    name: str
    field: str
    value: str | int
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


def derive_effective_values(config, source_metadata=None):
    version = getattr(source_metadata, 'fortios_version', None)
    refs = _VERSION_REFERENCES.get(version)
    if refs is None:
        return ()
    policy_reference, vip_reference = refs
    result = [FGEffectiveValue(item.vdom or 'root', 'policy', str(item.policy_id), 'action',
        effective_policy_action(item.action), version, policy_reference)
        for item in config.policies if item.action is None]
    result.extend(FGEffectiveValue(item.vdom or 'root', 'vip', item.name, 'type', 'static-nat',
        version, vip_reference) for item in config.vips if item.type is None)
    for item in config.addresses:
        if item.address_family != 'ipv4':
            continue
        if item.type is None:
            result.append(FGEffectiveValue(item.vdom or 'root', 'address', item.name, 'type', 'ipmask',
                version, vip_reference + '#page=355'))
        if item.type in {None, 'ipmask'} and item.subnet is None:
            result.append(FGEffectiveValue(item.vdom or 'root', 'address', item.name, 'subnet', '0.0.0.0 0.0.0.0',
                version, vip_reference + '#page=354'))
    for kind, items, defaults in (
        ('ip_pool', config.ip_pools, (('type', 'overload', 403),)),
        ('vip', config.vips, (('protocol', 'tcp', 572),)),
        ('policy', config.policies, (('nat', 'disable', 435), ('status', 'enable', 441),
            ('srcaddr_negate', 'disable', 440), ('dstaddr_negate', 'disable', 428),
            ('service_negate', 'disable', 440), ('utm_status', 'disable', 442),
            ('logtraffic', 'utm', 434))),
        ('interface', config.interfaces, (('mode', 'static', 1405), ('status', 'up', 1414))),
        ('static_route', config.static_routes, (('status', 'enable', 1013), ('distance', 10, 1012),
            ('dst', '0.0.0.0 0.0.0.0', 1012), ('priority', 1, 1013))),
        ('service', tuple(item for item in config.services if item.protocol == 'IP'), (('protocol_number', 0, 504),)),
        ('dhcp_server', config.dhcp_servers, (('status', 'enable', 1238), ('server_type', 'regular', 1238),
            ('ip_mode', 'range', 1237), ('dns_service', 'specify', 1236), ('lease_time', 604800, 1237))),
    ):
        for item in items:
            name = (item.policy_id if kind == 'policy' else item.id if kind == 'dhcp_server'
                    else item.seq_num if kind == 'static_route' else item.name)
            for field, value, page in defaults:
                if getattr(item, field) is None:
                    result.append(FGEffectiveValue(item.vdom or 'root', kind, str(name), field, value,
                        version, vip_reference + f'#page={page}'))
    # FortiOS 7.2.13 CLI reference, phase2-interface table, printed page 1939.
    for item in config.ipsec_phase2:
        for field, value in (('pfs', 'enable'), ('keylifeseconds', 43200)):
            if getattr(item, field) is None:
                result.append(FGEffectiveValue(item.vdom or 'root', 'ipsec_phase2', item.name, field,
                    value, version, vip_reference + '#page=1939'))
    # A settings block must be present and unambiguous in this VDOM. A
    # version header alone does not establish settings for a partial backup.
    settings_by_scope = {}
    for item in config.system_settings:
        if item.vdom is not None:
            settings_by_scope.setdefault(item.vdom, []).append(item)
    reference = _NAT_SETTINGS_REFERENCES.get(version)
    if reference:
        for scope, settings in settings_by_scope.items():
            if len(settings) != 1:
                continue
            item = settings[0]
            for field, value in (('ngfw_mode', 'profile-based'), ('central_nat', 'disable')):
                if getattr(item, field) is None and field not in item.explicit_fields and field.replace('_', '-') not in item.explicit_fields:
                    result.append(FGEffectiveValue(scope, 'system_settings', scope, field, value, version, reference))
    return tuple(result)


_INDEX: tuple[Any, dict[tuple[Any, str, str, str], str | int]] | None = None


def _get_index(values: Any) -> dict[tuple[Any, str, str, str], str | int]:
    global _INDEX
    if _INDEX is None or _INDEX[0] is not values:
        index: dict[tuple[Any, str, str, str], str | int] = {}
        for item in values:
            index.setdefault((item.vdom, item.kind, item.name, item.field), item.value)
        _INDEX = (values, index)
    return _INDEX[1]


def effective_value(derived, vdom, kind, name, field):
    values = getattr(derived, 'effective_values', ())
    if not values:
        return None
    return _get_index(values).get((vdom or 'root', kind, str(name), field))
