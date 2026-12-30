"""Explicit design settings; configured XML interfaces are not hardware inventory."""
from fwmigrate.vendors.fortigate.transform.address_families import (
    ipv4_dhcp_servers,
    ipv4_vips,
)
import re
from dataclasses import replace
from ipaddress import ip_network

# PA-800 Hardware Reference: data ports 1-12; MGT and HA are separate.
MODEL_PORTS = {'PA-820': tuple(f'ethernet1/{number}' for number in range(1, 13))}

# PAN-OS 11.1 standalone CLI hierarchy, network/ike/crypto-profiles.
VPN_LEGACY_CIPHERS = frozenset({"3des"})
VPN_CIPHERS = frozenset({"aes-128-cbc", "aes-192-cbc", "aes-256-cbc"}) | VPN_LEGACY_CIPHERS
VPN_HASHES = frozenset({"sha1", "sha256", "sha384", "sha512"})
# PAN-OS 11.1 ESP crypto documentation: GCM is AEAD, with authentication none.
# https://docs.paloaltonetworks.com/ngfw/help/11-1/network/network-network-profiles/network-network-profiles-ipsec-crypto
VPN_ESP_AEAD_CIPHERS = frozenset({"aes-128-gcm", "aes-256-gcm"})
VPN_ESP_CIPHERS = VPN_CIPHERS | VPN_ESP_AEAD_CIPHERS
# PAN-OS 11.1 non-FIPS compatibility matrix documents these legacy
# groups. They are retained as held candidates only, never rendered.
# https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-1/cipher-suites-supported-in-pan-os-11-1-ike-web-certs
# https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-1/cipher-suites-supported-in-pan-os-11-1-ipsec
VPN_LEGACY_GROUPS = frozenset({"group2", "group5"})
VPN_IKE_GROUPS = frozenset(f"group{n}" for n in (14, 15, 16, 19, 20, 21)) | VPN_LEGACY_GROUPS
VPN_ESP_GROUPS = VPN_IKE_GROUPS | {"no-pfs"}


def vpn_lifetime_unit(seconds):
    """Return an exact PAN-OS 11.1 lifetime unit and value."""
    if not isinstance(seconds, int) or isinstance(seconds, bool):
        return None
    for unit, multiplier, low, high in (("seconds", 1, 180, 65535),
                                        ("minutes", 60, 3, 65535),
                                        ("hours", 3600, 1, 65535),
                                        ("days", 86400, 1, 365)):
        value, remainder = divmod(seconds, multiplier)
        if not remainder and low <= value <= high:
            return unit, value
    return None


def _valid_scoped_key(value, kinds=None):
    if not isinstance(value, str):
        return False
    vdom, separator, identity = value.partition('/')
    if not vdom or not separator or not identity or '\n' in identity:
        return False
    if kinds is None:
        return True
    kind, separator, identity = identity.partition('/')
    return bool(separator and identity and kind in kinds and '\n' not in identity)


def parse_conversion_settings(value):
    if value is None:
        return {}
    if isinstance(value, dict) and set(value) & {'existing_vpns', 'vpn_parameters'}:
        raise ValueError('Legacy VPN settings are unavailable for FortiGate to PAN-OS conversion')
    if not isinstance(value, dict):
        raise ValueError('Invalid conversion settings')
    result = dict(value)
    # Discard the retired confirmation from previously saved workspace inputs.
    # It cannot override source-derived backup evidence.
    result.pop('vpn_source_backup_complete', None)
    if set(result) - {'target_model', 'panos_version', 'excluded_interfaces', 'management_profiles', 'generated_management_profiles', 'security_profiles', 'identity_mappings', 'identity_prerequisites', 'vip_external_zones', 'planning_scope'}:
        raise ValueError('Invalid conversion settings')
    if result.get('planning_scope', 'full') not in ('full', 'services', 'objects', 'addresses'):
        raise ValueError('Unsupported early conversion scope')
    if result.get('planning_scope', 'full') != 'full' and set(result) - {'planning_scope', 'panos_version'}:
        raise ValueError('Object-only scope does not accept network or policy settings')
    from .name_validation import zone_name_issue
    vip_zones = result.get('vip_external_zones', {})
    if not isinstance(vip_zones, dict):
        raise ValueError('VIP external zones must map VDOM to VIP name and target zone')
    for vdom, mappings in vip_zones.items():
        if not isinstance(vdom, str) or not vdom or not isinstance(mappings, dict):
            raise ValueError('Invalid scoped VIP external zones')
        for name, zone in mappings.items():
            if not isinstance(name, str) or not name or not isinstance(zone, str) or zone == 'any' or zone_name_issue(zone):
                raise ValueError('VIP original-packet destination zone must be an explicit valid target zone')
    identities = result.get('identity_mappings', {})
    if not isinstance(identities, dict):
        raise ValueError('Invalid scoped identity mappings')
    for vdom, mappings in identities.items():
        if not isinstance(vdom, str) or not isinstance(mappings, dict):
            raise ValueError('Invalid scoped identity mappings')
        for key, name in mappings.items():
            if (not isinstance(key, str) or not key.startswith(('user/', 'group/')) or not key.split('/', 1)[1]
                    or not valid_target_identity(name)):
                raise ValueError('Identity mappings require explicit target user/group names')
    prerequisites = result.get('identity_prerequisites', [])
    if not isinstance(prerequisites, list) or any(not isinstance(vdom, str) or not vdom for vdom in prerequisites):
        raise ValueError('Identity prerequisites must select source VDOMs')
    generated = result.get('generated_management_profiles', {})
    if not isinstance(generated, dict):
        raise ValueError('Invalid generated management profiles')
    normalized = {}
    for key, settings in generated.items():
        if (not isinstance(key, str) or '/' not in key or not isinstance(settings, dict)
                or set(settings) != {'permitted_ips'} or not isinstance(settings['permitted_ips'], list)
                or not 1 <= len(settings['permitted_ips']) <= 64):
            raise ValueError('Generated management profiles require reviewed permitted networks')
        try:
            networks = [str(ip_network(network, strict=True)) for network in settings['permitted_ips'] if isinstance(network, str)]
            if len(networks) != len(settings['permitted_ips']):
                raise ValueError('Invalid network')
        except ValueError as exc:
            raise ValueError('Management permitted networks must be explicit valid CIDRs') from exc
        normalized[key] = {'permitted_ips': sorted(set(networks))}
    if 'generated_management_profiles' in result:
        result['generated_management_profiles'] = normalized
    if result.get('target_model') not in {None, '', *MODEL_PORTS}:
        raise ValueError('Unsupported target hardware model')
    if result.get('panos_version') not in {None, '', '11.1'}:
        raise ValueError('Supported PAN-OS command version is 11.1')
    excluded = result.get('excluded_interfaces', [])
    if not isinstance(excluded, list) or any(not _valid_scoped_key(key) for key in excluded):
        raise ValueError('Excluded interfaces must preserve VDOM/name identity')
    if 'excluded_interfaces' in result:
        result['excluded_interfaces'] = sorted(set(excluded))
    profiles = result.get('management_profiles', {})
    if not isinstance(profiles, dict) or any(not isinstance(key, str) or '/' not in key
            or not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,31}', name) for key, name in profiles.items()):
        raise ValueError('Management profiles must map VDOM/interface to an existing target profile name')
    security_profiles = result.get('security_profiles', {})
    if not isinstance(security_profiles, dict) or any(not isinstance(key, str) or '/' not in key
            or not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_. -]{1,63}', name) or not name.strip()
            for key, name in security_profiles.items()):
        raise ValueError('Invalid reviewed target security profile groups')
    return result


def bind_vip_external_zones(plan, settings):
    """Verify explicit VIP external zone choices against planned zones."""
    references = set()
    for vdom, mappings in settings.get('vip_external_zones', {}).items():
        for name, zone in mappings.items():
            rules = [rule for rule in plan.nat_rules if (rule.source_vdom or 'root') == vdom
                     and rule.source_kind == 'vip' and rule.source_name == name]
            vsys = rules[0].target_vsys if rules else None
            if not vsys:
                raise ValueError(f'VIP {vdom}/{name} requires a selected target VSYS')
            if any(item.target_vsys == vsys and item.target_name == zone for item in plan.zones):
                continue
            raise ValueError(f'VIP {vdom}/{name}: original-packet destination zone is unavailable in target VSYS {vsys}')
            references.add((vsys, zone))
    return replace(plan, target_zone_references=tuple(sorted(references)))


def valid_target_identity(value):
    return (isinstance(value, str) and bool(value.strip()) and value == value.strip() and len(value) <= 255
        and value.casefold() not in {'any', 'known-user', 'unknown', 'pre-logon'}
        and not any(ord(character) < 32 or ord(character) == 127 for character in value))


def policy_identity_groups(source):
    groups = {}
    for policy in source.firewall.firewall_policies:
        vdom = policy.vdom or 'root'
        for kind, identities in (('user', policy.users), ('group', policy.groups)):
            for name in identities or ():
                key = f'{kind}/{name}'
                group = groups.setdefault((vdom, key), {'source_vdom': vdom, 'identity': key,
                    'message': f'{kind} {name}', 'proposed_value': name, 'member_keys': []})
                group['member_keys'].append(str(policy.policy_id))
    return list(groups.values())


def management_profile_groups(source):
    groups = {}
    for item in source.network.interfaces:
        if not item.allowaccess:
            continue
        vdom = item.vdom or 'root'
        protocols = tuple(sorted(set(item.allowaccess)))
        group = groups.setdefault((vdom, protocols), {'source_vdom': vdom,
            'identity': f'{vdom}/' + ','.join(protocols),
            'message': 'Explicit source administrative protocols: ' + ', '.join(protocols), 'member_keys': []})
        group['member_keys'].append(f'{vdom}/{item.name}')
    return list(groups.values())


def interface_consumers(source):
    consumers = {(item.vdom or 'root', item.interface) for item in source.network.interfaces if item.interface}
    consumers.update((item.vdom or 'root', name) for item in source.network.interfaces for name in item.members or ())
    consumers.update((item.vdom or 'root', name) for item in source.network.zones for name in item.members or ())
    consumers.update((item.vdom or 'root', name) for item in source.firewall.firewall_policies for name in (*(item.srcintf or ()), *(item.dstintf or ())))
    consumers.update((item.vdom or 'root', name) for item in source.nat.central_snat_rules for name in (*(item.srcintf or ()), *(item.dstintf or ())))
    consumers.update((item.vdom or 'root', item.device) for item in source.routing.static_routes)
    consumers.update((item.vdom or 'root', item.interface) for item in (*ipv4_dhcp_servers(source), *source.vpn.ipsec_phase1))
    consumers.update((item.vdom or 'root', item.extintf) for item in ipv4_vips(source))
    return consumers


def interface_scope_suggestions(source):
    consumers = interface_consumers(source)
    return [{'identity': f'{item.vdom or "root"}/{item.name}', 'reason': 'No explicit addressing, management access or source consumers; review before excluding.'}
            for item in source.network.interfaces if (item.type or '').lower() in {'physical', 'ethernet'}
            and not item.ip and not item.secondary_ips and not item.allowaccess and item.mode in {None, 'static'}
            and not (set(item.raw_extra) - {'snmp-index'}) and (item.vdom or 'root', item.name) not in consumers]
