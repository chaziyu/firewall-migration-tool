
import io
import pytest
from tests.web.migration_design_fixtures import SOURCE, setup, prepare, allocate
from tests.support.web import prepare_offline, generate_offline, offline_generation_request

def test_generated_management_profile_is_signed_with_its_interface_dependencies():
    source = SOURCE.replace('set type physical', 'set type physical\nset allowaccess ping ssh')
    client, payload = setup(None, source=source)
    data, payload = prepare_offline(client, {**payload, 'conversion_settings': {
        'generated_management_profiles': {'root/ping,ssh': {'permitted_ips': ['192.0.2.0/24']}}}})
    profile = next(row for row in data['draft']['configuration'] if row['family'] == 'management_profile')
    interface = next(row for row in data['draft']['configuration'] if row['family'] == 'interface' and row['source_name'] == 'port1')
    assert profile['status'] == interface['status'] == 'READY'
    assert profile['group_key'] in interface['dependencies']
    request = offline_generation_request(payload, data)
    generated = client.post('/api/migration/design/generate', json=request)
    assert generated.status_code == 200, generated.get_json()
    result = generated.get_json()
    assert any('interface-management-profile' in command and 'permitted-ip 192.0.2.0/24' in command for command in result['artifact']['commands'])
    changed = {**request, 'conversion_settings': {'generated_management_profiles': {'root/ping,ssh': {'permitted_ips': ['198.51.100.0/24']}}}}
    assert client.post('/api/migration/design/generate', json=changed).status_code == 409


def test_vip_address_can_be_approved_while_its_interface_and_nat_remain_blocked():
    source = SOURCE.replace('set ip 192.0.2.1 255.255.255.0', 'set ip malformed-primary') + '''config firewall vip
edit published
set type static-nat
set extintf port1
set extip 203.0.113.10
set mappedip 198.51.100.10
next
end
config firewall policy
edit 1
set srcintf port1
set dstintf vlan10
set srcaddr all
set dstaddr published
set action accept
set schedule always
set service ALL
next
end
'''
    client, payload = setup(None, source=source)
    data, payload = prepare_offline(client, payload)
    address = next(row for row in data['draft']['configuration'] if row['family'] == 'address' and row['source_name'] == 'published')
    assert address['status'] == 'READY'
    assert next(row for row in data['draft']['configuration'] if row['family'] == 'nat_rule')['status'] != 'READY'
    generated = generate_offline(client, payload, data, [address['group_key'], *address['dependencies']])
    assert generated.status_code == 200, generated.get_json()
    result = generated.get_json()
    assert result['artifact']['commands'] == ['set vsys vsys1 address published ip-netmask 203.0.113.10/32']
    assert not any(row['rendered'] for row in result['artifact']['report']['items'] if row['source_object_type'] in {'nat_rule', 'security_rule', 'interface'})

def test_offline_unapproved_port_proposals_allow_only_independently_approved_objects():
    client, payload = setup(None)
    data, payload = prepare_offline(client, payload)
    port = next(row for row in data['draft']['decisions'] if row['source_name'] == 'port1'
                and row['target_field'] == 'target_interface')
    assert port['proposed_value'] == 'ethernet1/1' and port['status'] == 'READY'
    assert not port['approved']
    assert next(row for row in data['draft']['configuration'] if row['family'] == 'address')['status'] == 'READY'
    selected = [row['decision_key'] for row in data['draft']['decisions'] if row['target_field'] == 'vsys']
    selected += [row['group_key'] for row in data['draft']['configuration'] if row['family'] == 'address']
    response = generate_offline(client, payload, data, selected)
    assert response.status_code == 200, response.get_json()
    plan = response.get_json()
    assert plan['plan_status'] == 'NEEDS_MAPPING'
    assert not plan['artifact']['report']['readiness']['migration']['complete']
    assert plan['artifact']['commands'] == ['set vsys vsys1 address net ip-netmask 192.0.2.0/24']


@pytest.mark.parametrize('issue', ['unmapped', 'management', 'malformed_ip', 'excluded'])
def test_partial_approval_preserves_unplanned_source_interfaces_in_report_and_bundle(issue):
    import hashlib
    import zipfile

    source = '''config system interface
edit port1
set type physical
set ip 192.0.2.1 255.255.255.0
%s
next
end
config firewall address
edit net
set subnet 192.0.2.0 255.255.255.0
next
end
''' % ('set allowaccess ping' if issue == 'management' else '')
    if issue == 'malformed_ip':
        source = source.replace('192.0.2.1 255.255.255.0', 'malformed-primary')
    client, payload = setup(None, source=source)
    settings = {'excluded_interfaces': ['root/port1']} if issue == 'excluded' else {}
    data, payload = prepare_offline(client, {**payload, 'conversion_settings': settings})
    address = next(row for row in data['draft']['configuration'] if row['family'] == 'address')
    selected = [address['group_key'], *address['dependencies']]
    response = generate_offline(client, payload, data, selected)
    assert response.status_code == 200, response.get_json()
    artifact = response.get_json()['artifact']
    report = artifact['report']
    items = [row for row in report['items'] if row['source_kind'] == 'interface' and row['source_name'] == 'port1'
             and row['source_object_type'] == 'interface']
    gaps = [row for row in report['coverage']['unplanned'] if row['source_kind'] == 'interface'
            and row['source_vdom'] == 'root' and row['source_name'] == 'port1']
    assert len(items) + len(gaps) == 1
    # Retained review plans preserve proposed interfaces, even when their
    # mapping or configuration group is not selected. They must be blocked,
    # never silently rendered or counted as a completed migration.
    if items:
        assert items[0]['render_disposition'] == 'BLOCK'
        assert not items[0]['rendered']
        assert not items[0]['satisfied']
        assert items[0]['blocking_reasons']
    elif issue != 'excluded':
        assert gaps[0]['readiness'] == 'PENDING'
        assert 'placement' in gaps[0]['reason']
        assert not report['coverage']['complete']
    assert not report['readiness']['migration']['complete']
    assert artifact['commands'] == ['set vsys vsys1 address net ip-netmask 192.0.2.0/24']
    expected = '\n'.join(artifact['commands']).encode()
    assert artifact['command_sha256'] == hashlib.sha256(expected).hexdigest()
    bundle = client.post('/api/migration/bundle', json={'source': payload['source'], 'artifact': artifact})
    assert bundle.status_code == 200
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        assert set(archive.namelist()) == {'palo_alto_config.set', 'source_inventory.xlsx'}
        assert archive.read('palo_alto_config.set') == expected


def test_offline_rejects_destination_without_parsing_it(monkeypatch):
    import fwmigrate.web_api.migration as api
    client, payload = setup(None)
    def forbidden(*args, **kwargs):
        pytest.fail("Retired destination input entered source analysis")
    monkeypatch.setattr(api, 'analyze_request_source', forbidden)
    response = client.post('/api/migration/design/prepare', json={**payload,
        'target_source': {'source_text': 'not XML'}, 'target_device': 'unused'})
    assert response.status_code == 400


def test_subinterface_identifier_is_independent_of_vlan_tag():
    client, payload = setup(None)
    data, payload = allocate(client, payload)
    vlan = next(row['decision_key'] for row in data['draft']['decisions']
                if row['source_name'] == 'vlan10' and row['target_field'] == 'target_interface')
    data, payload = prepare(client, {**payload, 'draft_overrides': {**payload['draft_overrides'], vlan: 'ethernet1/1.200'}})
    plan = generate_offline(client, payload, data)
    assert plan.status_code == 200, plan.get_json()
    assert 'set network interface ethernet ethernet1/1 layer3 units ethernet1/1.200 tag 10' in plan.get_json()['artifact']['commands']


def test_offline_service_name_collisions_block_approval():
    client, _ = setup(None)
    source = '''config firewall service custom
 edit source-service
 set tcp-portrange 8443
 next
end
config firewall service group
 edit bundle
 set member source-service
 next
end
'''
    evidence = client.post('/api/preview', data={'source_vendor': 'fortigate',
        'file': (io.BytesIO(source.encode()), 'services.conf')}).get_json()['source_evidence']
    data, payload = prepare(client, {'source': evidence, 'workflow_mode': 'OFFLINE_EXPORT',
        'service_name_overrides': {'root': {'source-service': 'bundle'}}})
    services = [row for row in data['draft']['configuration'] if row['family'] in {'service', 'service_group'}]
    assert len(services) == 2 and all(row['status'] == 'CONFLICT' for row in services)
    assert generate_offline(client, payload, data, [row['group_key'] for row in services]).status_code == 409


def test_offline_parent_proposal_unlocks_policy_nat_dhcp_and_routing_but_requires_approval():
    client, _ = setup(None)
    source = SOURCE + '''config firewall policy
 edit 1
  set name outbound
  set srcintf port1
  set dstintf vlan10
  set srcaddr all
  set dstaddr all
  set service ALL
  set schedule always
  set action accept
  set nat enable
 next
end
config system dhcp server
 edit 1
  set interface vlan10
  set status enable
  set server-type regular
  set ip-mode range
  set default-gateway 198.51.100.1
  set netmask 255.255.255.0
  config ip-range
   edit 1
    set start-ip 198.51.100.10
    set end-ip 198.51.100.50
   next
  end
 next
end
'''
    evidence = client.post('/api/preview', data={'source_vendor': 'fortigate',
        'file': (io.BytesIO(source.encode()), 'forwarding.conf')}).get_json()['source_evidence']
    data, payload = prepare(client, {'source': evidence, 'workflow_mode': 'OFFLINE_EXPORT'})
    dependent_families = {'security_rule', 'nat_rule', 'dhcp_server', 'static_route', 'zone'}
    assert client.post('/api/migration/design/generate', json=payload).status_code == 409
    assert all(not row['approved'] for row in data['draft']['decisions'])
    assert not data['draft']['context']['overrides']
    rows = [row for row in data['draft']['configuration'] if row['family'] in dependent_families]
    assert {row['family'] for row in rows} == dependent_families
    assert all(row['status'] == 'READY' for row in rows), [(row['family'], row['status'], row['blocking_reasons']) for row in rows]
    response = generate_offline(client, payload, data)
    assert response.status_code == 200, response.get_json()
    plan = response.get_json()
    assert plan['plan_status'] == 'READY'
    for section in ('rulebase security rules', 'rulebase nat rules', 'network dhcp interface',
                    'routing-table ip static-route', 'zone root-'):
        assert any(section in command for command in plan['artifact']['commands']), section

@pytest.mark.parametrize('unsupported', [False, True])
def test_offline_loopbacks_require_approval_and_gate_dependent_routes_and_policies(unsupported):
    source = '''config system interface
edit lo1
set type loopback
set ip 192.0.2.1 255.255.255.255
%s
next
edit lo2
set type loopback
set ip 198.51.100.1 255.255.255.255
next
end
config router static
edit 1
set dst 203.0.113.0 255.255.255.0
set gateway 192.0.2.254
set device lo1
next
end
config firewall policy
edit 1
set srcintf lo1
set dstintf lo2
set srcaddr all
set dstaddr all
set service ALL
set schedule always
set action accept
next
end
''' % ('set allowaccess ping' if unsupported else '')
    client, payload = setup(None, source=source)
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT'})
    identifiers = [row['proposed_value'] for row in data['draft']['decisions'] if row['target_field'] == 'target_interface']
    assert identifiers == ['loopback.1', 'loopback.2']
    assert all(not row['approved'] for row in data['draft']['decisions'])
    assert client.post('/api/migration/design/generate', json=payload).status_code == 409
    response = generate_offline(client, payload, data)
    assert response.status_code == 200, response.get_json()
    commands = response.get_json()['artifact']['commands']
    assert any('loopback units loopback.2' in command for command in commands)
    assert any('loopback units loopback.1' in command for command in commands) == (not unsupported)
    assert any('static-route' in command for command in commands) == (not unsupported)
    assert any('rulebase security' in command for command in commands) == (not unsupported)
    assert not response.get_json()['artifact']['report']['deployment_eligibility']['eligible']

def test_offline_aggregate_member_allocations_are_signed_dependencies_of_vlan_export():
    source = '''config system interface
edit port1
set type physical
next
edit port2
set type physical
next
edit bond
set type aggregate
set member port1 port2
set lacp-mode active
next
edit vlan10
set interface bond
set vlanid 10
set ip 198.51.100.1 255.255.255.0
next
end
'''
    client, payload = setup(None, source=source)
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT'})
    values = {row['decision_key']: 'ethernet1/' + row['source_name'][-1]
              for row in data['draft']['decisions'] if row['source_name'] in {'port1', 'port2'}}
    data, payload = prepare(client, {**payload, 'draft_overrides': values})
    aggregate = next(row for row in data['draft']['configuration'] if row['source_name'] == 'bond' and row['family'] == 'interface')
    assert aggregate['status'] == 'READY', aggregate
    assert set(values) <= set(aggregate['dependencies'])
    assert aggregate['configuration']['lacp_mode'] == 'active'
    assert not any(row['target_field'] == 'target_zone' and row['source_name'] in {'port1', 'port2'} for row in data['draft']['decisions'])
    request = offline_generation_request(payload, data)
    response = client.post('/api/migration/design/generate', json=request)
    assert response.status_code == 200, response.get_json()
    plan = response.get_json()
    assert 'set network interface ethernet ethernet1/1 aggregate-group ae1' in plan['artifact']['commands']
    assert any('aggregate-ethernet ae1 layer3 units ae1.10 tag 10' in command for command in plan['artifact']['commands'])
    assert not plan['artifact']['report']['deployment_eligibility']['eligible']
    # Stale member allocations cannot reuse the signed design.
    changed = {**request, 'draft_overrides': {**payload['draft_overrides'], next(iter(values)): 'ethernet1/9'}}
    assert client.post('/api/migration/design/generate', json=changed).status_code == 409

def test_parent_allocation_unlocks_vlan_and_approved_create_commands():
    client, payload = setup(None)
    data, payload = allocate(client, payload)
    rows = data['draft']['decisions']
    assert next(row for row in rows if row['source_name'] == 'vlan10' and row['target_field'] == 'target_interface')['proposed_value'] == 'ethernet1/1.10'
    assert next(row for row in rows if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')['operation'] == 'CREATE'
    result = generate_offline(client, payload, data)
    assert result.status_code == 200, result.get_json()
    plan = result.get_json()
    commands = plan['artifact']['commands']
    assert 'set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24' in commands
    assert any('units ethernet1/1.10 tag 10' in command for command in commands)
    assert 'set network virtual-router vr-root' in commands
    assert plan['render_summary']['create'] >= 1
    assert plan['artifact']['report']['approved_design_digest'] == data['draft']['digest']
    assert not plan['artifact']['report']['destination_verified']
    for path in ['/api/migration/command-preview', '/api/migration/download', '/api/migration/bundle']:
        response = client.post(path, json={'source': payload['source'], 'artifact': plan['artifact']})
        assert response.status_code == 200, response.get_json()


@pytest.mark.parametrize('settings', ['<ip><entry name="203.0.113.1/24"/></ip>', '<future-setting>unknown</future-setting>'])
def test_conflicting_or_unknown_target_settings_are_rejected(settings):
    client, payload = setup(None)
    target = {'source_text': '<config>' + settings + '</config>'}
    assert client.post('/api/migration/design/prepare', json={**payload, 'target_source': target}).status_code == 400


def test_template_reference_cannot_enter_offline_planning():
    client, payload = setup(None)
    assert client.post('/api/migration/design/prepare', json={**payload, 'reference_role': 'TEMPLATE'}).status_code == 400


def test_inspection_remains_manual_with_complete_placement_and_mixed_causes():
    client, payload = setup(None)
    policy = '''config firewall policy
 edit 1
 set name inspect
 set srcintf port1
 set dstintf vlan10
 set srcaddr all
 set dstaddr all
 set service ALL
 set action accept
 set inspection-mode flow
 next
end
'''
    source = SOURCE + policy
    payload['source'] = client.post('/api/preview', data={'source_vendor': 'fortigate',
        'file': (io.BytesIO(source.encode()), 'inspection.conf')}).get_json()['source_evidence']
    data, payload = allocate(client, payload)
    row = next(row for row in data['draft']['configuration'] if row['family'] == 'security_rule')
    assert row['status'] == 'UNSUPPORTED'
    issue = next(issue for issue in data['draft']['issues'] if issue['code'] == 'INSPECTION_UNSUPPORTED')
    assert issue['category'] == 'MANUAL' and issue['action'] is None
    response = generate_offline(client, payload, data)
    assert response.status_code == 200, response.get_json()
    artifact = response.get_json()['artifact']
    assert not any('rulebase security' in command for command in artifact['commands'])
    assert artifact['report']['deployment_eligibility']['eligible'] is False
    data, _ = prepare(client, {**payload, 'draft_overrides': {}})
    assert any(issue['code'] == 'INSPECTION_UNSUPPORTED' for issue in data['draft']['issues'])
    assert any(issue['code'] == 'INSPECTION_UNSUPPORTED' for issue in data['draft']['issues'])

def test_missing_parent_is_one_task_with_deduplicated_dependent_scope():
    client, payload = setup(None)
    data, payload = prepare(client, payload)
    # An invalid explicit parent allocation must not unlock dependent commands.
    port_key = next(row['decision_key'] for row in data['draft']['decisions']
        if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')
    data, payload = prepare(client, {**payload, 'draft_overrides': {port_key: 'bad interface'}})
    tasks = [issue for issue in data['draft']['issues'] if issue['action'] and issue['action']['decision_key'] == port_key]
    assert len(tasks) == 1
    assert len(tasks[0]['affected_keys']) == len(set(tasks[0]['affected_keys']))
    assert any(row['source_name'] == 'vlan10' for row in tasks[0]['affected_sources'])


def test_many_dependent_vlans_keep_deduplicated_evidence():
    source = 'config system interface\nedit port1\nset type physical\nnext\n' + ''.join(
        f'edit vlan{number}\nset interface port1\nset vlanid {number}\nnext\n'
        for number in range(10, 110)) + 'end\n'
    client, payload = setup(None, source=source)
    data, payload = prepare(client, payload)
    port_key = next(row['decision_key'] for row in data['draft']['decisions']
        if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')
    data, payload = prepare(client, {**payload, 'draft_overrides': {port_key: 'bad interface'}})
    tasks = [issue for issue in data['draft']['issues'] if issue['action'] and issue['action']['decision_key'] == port_key]
    assert len(tasks) == 1
    assert len(tasks[0]['affected_keys']) == len(set(tasks[0]['affected_keys']))
    assert data['draft'] == prepare(client, payload)[0]['draft']


def test_offline_supported_objects_export_without_destination_eligibility():
    client, payload = setup(None)
    data, payload = prepare(client, {**payload, 'conversion_settings': {'planning_scope': 'addresses'}})
    result = generate_offline(client, payload, data)
    assert result.status_code == 200, result.get_json()
    artifact = result.get_json()['artifact']
    assert any('address net' in command for command in artifact['commands'])
    assert artifact['report']['deployment_eligibility']['eligible'] is False
    assert artifact['report']['readiness']['migration']['complete'] is False


