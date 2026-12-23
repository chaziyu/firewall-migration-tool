
import io
import pytest
from tests.web.migration_design_fixtures import SOURCE, TARGET, setup, prepare, allocate, approve

def test_generated_management_profile_is_signed_with_its_interface_dependencies():
    source = SOURCE.replace('set type physical', 'set type physical\nset allowaccess ping ssh')
    client, payload = setup(None, source=source)
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT', 'conversion_settings': {
        'generated_management_profiles': {'root/ping,ssh': {'permitted_ips': ['192.0.2.0/24']}}}})
    profile = next(row for row in data['draft']['configuration'] if row['family'] == 'management_profile')
    interface = next(row for row in data['draft']['configuration'] if row['family'] == 'interface' and row['source_name'] == 'port1')
    assert profile['status'] == interface['status'] == 'READY'
    assert profile['group_key'] in interface['dependencies']
    approved = approve(client, payload, data)
    assert approved.status_code == 200, approved.get_json()
    request = {**payload, 'decision_document': approved.get_json()['decision_document']}
    generated = client.post('/api/migrate', json=request)
    assert generated.status_code == 200, generated.get_json()
    result = generated.get_json()
    assert any('interface-management-profile' in command and 'permitted-ip 192.0.2.0/24' in command for command in result['commands'])
    changed = {**request, 'conversion_settings': {'generated_management_profiles': {'root/ping,ssh': {'permitted_ips': ['198.51.100.0/24']}}}}
    assert client.post('/api/migrate', json=changed).status_code == 400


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
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT'})
    address = next(row for row in data['draft']['configuration'] if row['family'] == 'address' and row['source_name'] == 'published')
    assert address['status'] == 'READY'
    assert next(row for row in data['draft']['configuration'] if row['family'] == 'nat_rule')['status'] != 'READY'
    approved = approve(client, payload, data, [address['group_key'], *address['dependencies']])
    assert approved.status_code == 200, approved.get_json()
    result = client.post('/api/migrate', json={**payload, 'decision_document': approved.get_json()['decision_document']}).get_json()
    assert result['commands'] == ['set vsys vsys1 address published ip-netmask 203.0.113.10/32']
    assert not any(row['rendered'] for row in result['report']['items'] if row['source_object_type'] in {'nat_rule', 'security_rule', 'interface'})

def test_offline_unapproved_port_proposals_allow_only_independently_approved_objects():
    client, payload = setup(None)
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT'})
    port = next(row for row in data['draft']['decisions'] if row['source_name'] == 'port1'
                and row['target_field'] == 'target_interface')
    assert port['proposed_value'] == 'ethernet1/1' and port['status'] == 'READY'
    assert not port['approved']
    assert next(row for row in data['draft']['configuration'] if row['family'] == 'address')['status'] == 'READY'
    selected = [row['decision_key'] for row in data['draft']['decisions'] if row['target_field'] == 'vsys']
    selected += [row['group_key'] for row in data['draft']['configuration'] if row['family'] == 'address']
    payload['decision_document'] = approve(client, payload, data, selected).get_json()['decision_document']
    response = client.post('/api/migrate', json=payload)
    assert response.status_code == 200, response.get_json()
    plan = response.get_json()
    assert plan['plan_status'] == 'NEEDS_MAPPING'
    assert not plan['report']['readiness']['migration']['complete']
    assert plan['commands'] == ['set vsys vsys1 address net ip-netmask 192.0.2.0/24']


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
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT', 'conversion_settings': settings})
    address = next(row for row in data['draft']['configuration'] if row['family'] == 'address')
    selected = [address['group_key'], *address['dependencies']]
    response = approve(client, payload, data, selected)
    assert response.status_code == 200, response.get_json()
    response = client.post('/api/migrate', json={**payload, 'decision_document': response.get_json()['decision_document']})
    assert response.status_code == 200, response.get_json()
    artifact = response.get_json()['artifact']
    report = artifact['report']
    items = [row for row in report['items'] if row['source_kind'] == 'interface' and row['source_name'] == 'port1'
             and row['source_object_type'] == 'interface']
    gaps = [row for row in report['coverage']['unplanned'] if row['source_kind'] == 'interface'
            and row['source_vdom'] == 'root' and row['source_name'] == 'port1']
    assert len(items) + len(gaps) == 1
    if issue != 'excluded':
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


def test_offline_does_not_parse_or_discover_supplied_destination(monkeypatch):
    import fwmigrate.web_api.migration as api
    client, payload = setup(None)
    analyze = api.analyze_request_source
    def source_only(payload, vendor, **kwargs):
        assert vendor == 'fortigate'
        return analyze(payload, vendor, **kwargs)
    monkeypatch.setattr(api, 'analyze_request_source', source_only)
    data, _ = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT',
                              'target_source': {'source_text': 'not XML'}, 'target_device': 'unused'})
    assert not data['draft']['destination_verified']
    assert data['target_evidence'] is None


@pytest.mark.parametrize('offline', [True, False])
def test_subinterface_identifier_is_independent_of_vlan_tag(offline):
    client, payload = setup(None if offline else TARGET)
    if offline:
        payload['workflow_mode'] = 'OFFLINE_EXPORT'
    data, payload = allocate(client, payload)
    vlan = next(row['decision_key'] for row in data['draft']['decisions']
                if row['source_name'] == 'vlan10' and row['target_field'] == 'target_interface')
    data, payload = prepare(client, {**payload, 'draft_overrides': {**payload['draft_overrides'], vlan: 'ethernet1/1.200'}})
    approved = approve(client, payload, data)
    assert approved.status_code == 200, approved.get_json()
    plan = client.post('/api/migrate', json={**payload, 'decision_document': approved.get_json()['decision_document']})
    assert plan.status_code == 200, plan.get_json()
    assert 'set network interface ethernet ethernet1/1 layer3 units ethernet1/1.200 tag 10' in plan.get_json()['commands']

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
    assert approve(client, payload, data, [row['group_key'] for row in services]).status_code == 409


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
    assert client.post('/api/migrate', json=payload).status_code == 400
    assert all(row['review_state'] == 'PENDING' for row in data['decisions']['decisions'])
    assert not data['draft']['context']['overrides']
    rows = [row for row in data['draft']['configuration'] if row['family'] in dependent_families]
    assert {row['family'] for row in rows} == dependent_families
    assert all(row['status'] == 'READY' for row in rows), [(row['family'], row['status'], row['blocking_reasons']) for row in rows]
    approved = approve(client, payload, data)
    assert approved.status_code == 200, approved.get_json()
    response = client.post('/api/migrate', json={**payload, 'decision_document': approved.get_json()['decision_document']})
    assert response.status_code == 200, response.get_json()
    plan = response.get_json()
    assert plan['plan_status'] == 'READY'
    for section in ('rulebase security rules', 'rulebase nat rules', 'network dhcp interface',
                    'routing-table ip static-route', 'zone root-'):
        assert any(section in command for command in plan['commands']), section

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
    assert all(row['review_state'] == 'PENDING' for row in data['decisions']['decisions'])
    assert client.post('/api/migrate', json=payload).status_code == 400
    response = approve(client, payload, data)
    assert response.status_code == 200, response.get_json()
    payload['decision_document'] = response.get_json()['decision_document']
    response = client.post('/api/migrate', json=payload)
    assert response.status_code == 200, response.get_json()
    commands = response.get_json()['commands']
    assert any('loopback units loopback.2' in command for command in commands)
    assert any('loopback units loopback.1' in command for command in commands) == (not unsupported)
    assert any('static-route' in command for command in commands) == (not unsupported)
    assert any('rulebase security' in command for command in commands) == (not unsupported)
    assert not response.get_json()['report']['deployment_eligibility']['eligible']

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
    approval = approve(client, payload, data)
    assert approval.status_code == 200, approval.get_json()
    payload['decision_document'] = approval.get_json()['decision_document']
    response = client.post('/api/migrate', json=payload)
    assert response.status_code == 200, response.get_json()
    plan = response.get_json()
    assert 'set network interface ethernet ethernet1/1 aggregate-group ae1' in plan['commands']
    assert any('aggregate-ethernet ae1 layer3 units ae1.10 tag 10' in command for command in plan['commands'])
    assert not plan['report']['deployment_eligibility']['eligible']
    # Stale member allocations cannot reuse the signed design.
    payload['draft_overrides'][next(iter(values))] = 'ethernet1/9'
    assert client.post('/api/migrate', json=payload).status_code == 400

def test_parent_allocation_unlocks_vlan_and_approved_additive_commands():
    client, payload = setup()
    data, payload = allocate(client, payload)
    rows = data['draft']['decisions']
    assert next(row for row in rows if row['source_name'] == 'vlan10' and row['target_field'] == 'target_interface')['proposed_value'] == 'ethernet1/1.10'
    assert next(row for row in rows if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')['operation'] == 'CONFIGURE'
    response = approve(client, payload, data)
    assert response.status_code == 200, response.get_json()
    document = response.get_json()['decision_document']
    result = client.post('/api/migrate', json={**payload, 'decision_document': document})
    assert result.status_code == 200, result.get_json()
    plan = result.get_json()
    commands = plan['commands']
    assert 'set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24' in commands
    assert 'set network interface ethernet ethernet1/1 layer3' not in commands
    assert any('units ethernet1/1.10 tag 10' in command for command in commands)
    assert 'set network virtual-router vr-root' in commands
    assert plan['render_dispositions']['CONFIGURE'] >= 1
    assert plan['report']['approved_design_digest'] == data['draft']['digest']
    assert plan['report']['destination_verified']
    for path in ['/api/migration/command-preview', '/api/migration/download', '/api/migration/bundle']:
        response = client.post(path, json={'source': payload['source'], 'artifact': plan['artifact']})
        assert response.status_code == 200, response.get_json()

@pytest.mark.parametrize('settings', ['<ip><entry name="203.0.113.1/24"/></ip>', '<future-setting>unknown</future-setting>'])
def test_conflicting_or_unknown_target_settings_block_additive_configuration(settings):
    client, payload = setup(TARGET.replace('<layer3/>', f'<layer3>{settings}</layer3>'))
    data, payload = allocate(client, payload)
    row = next(row for row in data['draft']['decisions'] if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')
    assert row['status'] == 'CONFLICT'
    response = approve(client, payload, data, [row['decision_key']])
    assert response.status_code == 409


def test_template_address_match_does_not_allocate_a_physical_port():
    client, payload = setup(TARGET.replace('<layer3/>', '<layer3><ip><entry name="192.0.2.1/24"/></ip></layer3>'), 'TEMPLATE')
    data, _ = prepare(client, payload)
    physical = next(row for row in data['draft']['decisions'] if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')
    assert physical['proposed_value'] is None

def test_inspection_remains_manual_with_complete_placement_and_mixed_causes():
    client, payload = setup()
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
    response = approve(client, payload, data)
    assert response.status_code == 200
    artifact = client.post('/api/migrate', json={**payload, 'decision_document': response.get_json()['decision_document']}).get_json()['artifact']
    assert not any('rulebase security' in command for command in artifact['commands'])
    assert artifact['report']['deployment_eligibility']['eligible'] is False
    data, _ = prepare(client, {**payload, 'draft_overrides': {}})
    assert any(issue['code'] == 'INSPECTION_UNSUPPORTED' for issue in data['draft']['issues'])
    assert any(issue['action'] for issue in data['draft']['issues'])

def test_missing_parent_is_one_task_with_deduplicated_dependent_scope():
    client, payload = setup()
    data, _ = prepare(client, payload)
    port_key = next(row['decision_key'] for row in data['draft']['decisions']
        if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')
    tasks = [
        issue for issue in data['draft']['issues'] if issue['action'] and issue['action']['decision_key'] == port_key]
    assert len(tasks) == 1
    assert len(tasks[0]['affected_keys']) == len(set(tasks[0]['affected_keys']))
    assert any(row['source_name'] == 'vlan10' for row in tasks[0]['affected_sources'])
    assert any(row['source_name'] == '1' for row in tasks[0]['affected_sources'])
    assert tasks[0]['explanation'] == 'Assign a target interface for port1.'
    assert any('Unresolved prerequisite:' in reason for reason in tasks[0]['explanations'])


def test_many_dependent_vlans_keep_one_short_instruction_and_all_evidence():
    source = 'config system interface\nedit port1\nset type physical\nnext\n' + ''.join(
        f'edit vlan{number}\nset interface port1\nset vlanid {number}\nnext\n'
        for number in range(10, 110)) + 'end\n'
    client, payload = setup(None, source=source)
    data, payload = prepare(client, {**payload, 'workflow_mode': 'DESTINATION_AWARE'})
    payload['draft_overrides'] = {row['decision_key']: 'vsys1' for row in data['draft']['decisions'] if row['target_field'] == 'vsys'}
    data, _ = prepare(client, payload)
    tasks = data['draft']['issues']
    assert len(tasks) == 1
    task = tasks[0]
    assert task['explanation'] == 'Assign a target interface for port1.'
    assert len(task['explanations']) > 100
    assert len(task['affected_sources']) == 101
    assert len(task['affected_keys']) == len(set(task['affected_keys']))
    assert data['draft'] == prepare(client, payload)[0]['draft']


def test_offline_supported_objects_export_without_destination_eligibility():
    client, payload = setup(target=None, role='TEMPLATE')
    data, payload = prepare(client, {**payload, 'reference_role': 'TEMPLATE'})
    vsys = next(row['decision_key'] for row in data['draft']['decisions'] if row['target_field'] == 'vsys')
    data, payload = prepare(client, {**payload, 'draft_overrides': {vsys: 'vsys1'}})
    response = approve(client, payload, data)
    assert response.status_code == 200
    result = client.post('/api/migrate', json={**payload,
        'decision_document': response.get_json()['decision_document']})
    assert result.status_code == 200, result.get_json()
    artifact = result.get_json()['artifact']
    assert any('address net' in command for command in artifact['commands'])
    assert artifact['report']['deployment_eligibility']['eligible'] is False
    assert artifact['report']['readiness']['export']['status'] == 'PARTIAL'
