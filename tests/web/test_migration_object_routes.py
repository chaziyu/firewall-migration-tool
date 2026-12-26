
import io
import pytest
from tests.web.migration_design_fixtures import SOURCE, TARGET, setup, prepare, approve

def test_vip_original_destination_zone_requires_current_signed_approval_and_identical_exports():
    import hashlib
    import zipfile
    source = SOURCE + '''config system zone
 edit outside
  set interface port1
 next
 edit inside
  set interface vlan10
 next
end
config firewall vip
 edit web
  set type static-nat
  set extip 203.0.113.10
  set mappedip 198.51.100.10
  set extintf any
 next
end
config firewall policy
 edit 1
  set srcintf outside
  set dstintf inside
  set srcaddr all
  set dstaddr web
  set service ALL
  set action accept
  set schedule always
 next
end
'''
    client, payload = setup(None, source=source)
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT'})
    assert any(row['code'] == 'VIP_EXTERNAL_ZONE_REQUIRED' for row in data['draft']['findings'])
    assert next(row for row in data['draft']['configuration'] if row['family'] == 'nat_rule')['status'] != 'READY'
    settings = {'vip_external_zones': {'root': {'web': 'outside'}}}
    data, payload = prepare(client, {**payload, 'conversion_settings': settings})
    assert data['draft']['context']['conversion_settings'] == settings
    nat = next(row for row in data['draft']['configuration'] if row['family'] == 'nat_rule')
    assert nat['status'] == 'READY', nat
    assert nat['configuration']['to_zones'] == ['outside']
    assert client.post('/api/migrate', json=payload).status_code == 400
    response = approve(client, payload, data)
    assert response.status_code == 200, response.get_json()
    approved = {**payload, 'decision_document': response.get_json()['decision_document']}
    result = client.post('/api/migrate', json=approved)
    assert result.status_code == 200, result.get_json()
    artifact = result.get_json()['artifact']
    commands = artifact['commands']
    assert any('rulebase nat rules web to [ outside ]' in command for command in commands)
    downloaded = client.post('/api/migration/download', json={'source': payload['source'], 'artifact': artifact})
    assert downloaded.status_code == 200
    assert downloaded.data == '\n'.join(commands).encode()
    assert artifact['report']['command_sha256'] == hashlib.sha256(downloaded.data).hexdigest()
    bundle = client.post('/api/migration/bundle', json={'source': payload['source'], 'artifact': artifact})
    assert bundle.status_code == 200
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        assert archive.read('palo_alto_config.set') == downloaded.data
    changed = {**approved, 'conversion_settings': {'vip_external_zones': {'root': {'web': 'inside'}}}}
    assert client.post('/api/migrate', json=changed).status_code == 400
    rebuilt, _ = prepare(client, changed)
    assert not rebuilt['approval_readiness']['current']


def test_automatic_names_profile_mapping_and_split_nat_export_the_approved_values():
    nat_source = '''config system interface
 edit inside
  set type physical
  set ip 10.0.0.1 255.255.255.0
 next
 edit outside
  set type physical
  set ip 203.0.113.1 255.255.255.0
 next
end
config firewall service custom
 edit web
  set tcp-portrange 8443
 next
 edit dns
  set udp-portrange 5353
 next
end
config firewall service group
 edit clients
  set member web dns
 next
end
config firewall policy
 edit 1
  set name outbound
  set srcintf inside
  set dstintf outside
  set srcaddr all
  set dstaddr all
  set action accept
  set schedule always
  set service clients
  set nat enable
  set utm-status enable
  set ips-sensor strict
 next
end
'''
    source = nat_source.replace('web', 'web/8443')
    client, payload = setup(None, source=source)
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT'})
    group = next(row for row in data['draft']['findings'] if row['code'] == 'SECURITY_PROFILE_REQUIRED')
    data, payload = prepare(client, {**payload, 'conversion_settings': {'panos_version': '11.1',
        'security_profiles': {group['identity']: 'reviewed-protection'}}})
    service = next(row for row in data['draft']['configuration'] if row['source_name'] == 'web/8443')
    assert service['status'] == 'READY' and '/' not in service['target_name']
    nat = [row for row in data['draft']['configuration'] if row['family'] == 'nat_rule']
    assert len(nat) == 2 and all(row['status'] == 'READY' for row in nat)
    response = approve(client, payload, data)
    assert response.status_code == 200, response.get_json()
    payload['decision_document'] = response.get_json()['decision_document']
    response = client.post('/api/migrate', json=payload)
    assert response.status_code == 200, response.get_json()
    result = response.get_json()
    assert any(command.endswith('profile-setting group [ reviewed-protection ]') for command in result['commands'])
    assert any(command.endswith('service ' + service['target_name']) for command in result['commands'])
    downloaded = client.post('/api/migration/download', json={'source': payload['source'], 'artifact': result['artifact']})
    assert downloaded.status_code == 200
    assert downloaded.data == '\n'.join(result['commands']).encode()

def test_offline_address_service_only_and_unsupported_coverage():
    client, payload = setup(None)
    source = '''config firewall address
 edit Web_Server
  set subnet 192.0.2.10 255.255.255.255
 next
end
config firewall service custom
 edit TCP_8443
  set tcp-portrange 8443
 next
end
'''
    for unsupported in ('', 'config user local\n edit manual\n set type password\n next\nend\n'):
        evidence = client.post('/api/preview', data={'source_vendor': 'fortigate',
            'file': (io.BytesIO((source + unsupported).encode()), 'objects.conf')}).get_json()['source_evidence']
        data, payload = prepare(client, {'source': evidence, 'workflow_mode': 'OFFLINE_EXPORT'})
        scope = next(row for row in data['draft']['decisions'] if row['target_field'] == 'vsys')
        assert scope['proposed_value'] == 'vsys1' and not scope['approved']
        assert not any(row['target_field'] == 'target_interface' for row in data['draft']['decisions'])
        approved = approve(client, payload, data)
        assert approved.status_code == 200, approved.get_json()
        plan = client.post('/api/migrate', json={**payload, 'decision_document': approved.get_json()['decision_document']}).get_json()
        assert plan['plan_status'] == 'READY'
        assert plan['report']['readiness']['migration']['scope_complete'] is True
        assert plan['report']['readiness']['migration']['complete'] is (not bool(unsupported))
        assert any('address Web_Server ip-netmask' in command for command in plan['commands'])
        assert any('service TCP_8443 protocol tcp port 8443' in command for command in plan['commands'])
        if unsupported:
            assert plan['report']['coverage']['outside_scope_count'] > 0
            assert all(row.get('scope_excluded') for row in plan['report']['coverage']['unplanned'])

def test_offline_vpn_crypto_profile_export_stays_partial_and_never_exports_authentication():
    source = '''config vpn ipsec phase1-interface
edit peer
set ike-version 2
set authmethod psk
set psksecret test-secret-must-not-export
set proposal aes256-sha256
set dhgrp 14
set keylife 28800
set remote-gw 203.0.113.2
next
end
config vpn ipsec phase2-interface
edit traffic
set phase1name peer
set proposal aes128-sha256
set pfs enable
set dhgrp 14
set keylifeseconds 3600
set src-subnet 192.0.2.0 255.255.255.0
set dst-subnet 198.51.100.0 255.255.255.0
next
end
'''
    client, payload = setup(None, source=source)
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT'})
    profiles = [row for row in data['draft']['configuration'] if row['family'] in {'ike_crypto_profile', 'ipsec_crypto_profile'}]
    assert len(profiles) == 2 and all(row['status'] == 'READY' for row in profiles), profiles
    assert client.post('/api/migrate', json=payload).status_code == 400
    approved = approve(client, payload, data)
    assert approved.status_code == 200, approved.get_json()
    payload['decision_document'] = approved.get_json()['decision_document']
    response = client.post('/api/migrate', json=payload)
    assert response.status_code == 200, response.get_json()
    plan = response.get_json()
    assert len([command for command in plan['commands'] if 'crypto-profiles' in command]) == 8
    assert not any(' gateway ' in command or 'tunnel ipsec' in command for command in plan['commands'])
    assert 'test-secret-must-not-export' not in response.get_data(as_text=True)
    assert not plan['report']['readiness']['migration']['complete']
    assert not plan['report']['deployment_eligibility']['eligible']
    download = client.post('/api/migration/download', json={'source': payload['source'], 'artifact': plan['artifact']})
    assert download.status_code == 200
    assert download.data == '\n'.join(plan['commands']).encode()
    import hashlib
    import zipfile
    request = {'source': payload['source'], 'artifact': plan['artifact']}
    assert hashlib.sha256(download.data).hexdigest() == plan['artifact']['command_sha256']
    assert client.post('/api/migration/command-preview', json=request).get_json()['commands'] == plan['commands']
    bundle = client.post('/api/migration/bundle', json=request)
    assert bundle.status_code == 200
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        assert archive.read(next(name for name in archive.namelist() if name.endswith('.set'))) == download.data


def test_existing_destination_crypto_profile_is_not_overwritten_or_assumed_reusable():
    source = '''config vpn ipsec phase1-interface
edit peer
set proposal aes256-sha256
set dhgrp 14
set keylife 28800
next
end
'''
    target = TARGET.replace('<network>', '<network><ike><crypto-profiles><ike-crypto-profiles>'
        '<entry name="root-peer-ike"/></ike-crypto-profiles></crypto-profiles></ike>')
    client, payload = setup(target, source=source)
    data, payload = prepare(client, payload)
    profile = next(row for row in data['draft']['configuration'] if row['family'] == 'ike_crypto_profile')
    assert profile['status'] != 'READY'
    assert profile['target_comparison']['status'] == 'AMBIGUOUS'
    assert approve(client, payload, data, groups=[profile['group_key']]).status_code == 409


@pytest.mark.parametrize('source,expected,blocked', [
    ('config firewall address\nedit selected\nset type fqdn\nset fqdn example.org\n'
     'set subnet 192.0.2.0 255.255.255.0\nnext\nend\n', 'address selected fqdn example.org', False),
    ('config firewall address\nedit selected\nset type fqdn\nset fqdn example.org\n'
     'set future-match enable\nnext\nend\n', 'address selected ', True),
    ('config firewall service custom\nedit selected\nset tcp-portrange 443\n'
     'set iprange 192.0.2.0/24\nset session-ttl 60\nnext\nend\n', 'service selected ', True),
    ('config firewall service custom\nedit selected\nset tcp-portrange 70000\nnext\nend\n', 'service selected ', True),
    ('config firewall address\nedit selected\nset type iprange\nset start-ip 192.0.2.50\n'
     'set end-ip 192.0.2.1\nnext\nend\n', 'address selected ', True),
], ids=['explicit-fqdn', 'unknown-address-setting', 'service-semantics', 'invalid-port', 'reversed-range'])
def test_object_semantics_and_values_gate_signed_exports(source, expected, blocked):
    address, service = ('all', 'selected') if 'service custom' in source else ('selected', 'ALL')
    policies = (f'config firewall policy\nedit 1\nset name consuming\nset srcintf any\nset dstintf any\n'
        f'set srcaddr {address}\nset dstaddr all\nset service {service}\nset schedule always\nset action deny\nnext\n'
        'edit 2\nset name successor\nset srcintf any\nset dstintf any\nset srcaddr all\nset dstaddr all\n'
        'set service ALL\nset schedule always\nset action accept\nnext\nend\n')
    client, payload = setup(None, source=SOURCE + source + policies)
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT'})
    item = next(row for row in data['draft']['configuration'] if row['source_name'] == 'selected')
    assert (item['status'] != 'READY') == blocked
    assert all((row['status'] != 'READY') == blocked for row in data['draft']['configuration']
               if row['family'] == 'security_rule')
    if blocked:
        assert approve(client, payload, data, [item['group_key'], *item['dependencies']]).status_code == 409
    approved = approve(client, payload, data)
    assert approved.status_code == 200, approved.get_json()
    response = client.post('/api/migrate', json={**payload, 'decision_document': approved.get_json()['decision_document']})
    assert response.status_code == 200, response.get_json()
    result = response.get_json()
    assert any(expected in command for command in result['commands']) != blocked
    assert any('rules successor ' in command for command in result['commands']) != blocked
    request = {'source': payload['source'], 'artifact': result['artifact']}
    preview = client.post('/api/migration/command-preview', json=request)
    download = client.post('/api/migration/download', json=request)
    assert preview.status_code == download.status_code == 200
    assert preview.get_json()['commands'] == result['commands']
    assert download.data == '\n'.join(result['commands']).encode()


def test_signed_bundle_preserves_oversized_source_evidence():
    import zipfile
    from openpyxl import load_workbook

    evidence = 'retained-' + 'x' * 40000 + '-tail\x01'
    source = SOURCE.replace('set subnet 192.0.2.0 255.255.255.0',
                            'set subnet 192.0.2.0 255.255.255.0\nset comment "' + evidence + '"')
    client, payload = setup(None, source=source)
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT'})
    approved = approve(client, payload, data)
    assert approved.status_code == 200, approved.get_json()
    result = client.post('/api/migrate', json={**payload,
        'decision_document': approved.get_json()['decision_document']}).get_json()
    response = client.post('/api/migration/bundle', json={'source': payload['source'], 'artifact': result['artifact']})
    assert response.status_code == 200, response.get_json()
    with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
        workbook = load_workbook(io.BytesIO(archive.read('source_inventory.xlsx')))
    rows = list(workbook['Text Overflow'].values)[1:]
    addresses = ''.join(row[4] for row in rows if row[0] == 'Addresses')
    assert evidence.replace('\x01', '\\u0001') in addresses
    inventory = ''.join(row[4] for row in rows if row[0] == 'Source Inventory')
    assert evidence.replace('\x01', '\\u0001') in inventory
