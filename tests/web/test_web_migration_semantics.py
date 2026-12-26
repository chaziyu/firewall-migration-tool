import io
import zipfile

import pytest

from tests.support.web import setup, prepare_offline, generate_offline


INTERFACES = '''config system interface
 edit lan1
  set type physical
  set ip 192.0.2.1 255.255.255.0
 next
 edit lan2
  set type physical
  set ip 192.0.3.1 255.255.255.0
 next
 edit wan
  set type physical
  set ip 198.51.100.1 255.255.255.0
 next
end
config firewall address
 edit independent
  set type ipmask
  set subnet 203.0.113.10 255.255.255.255
 next
end
'''


def policy(policy_id, name, *, source='lan1', destination='all', nat='disable', schedule='always', extra=''):
    return f'''config firewall policy
 edit {policy_id}
  set name {name}
  set srcintf {source}
  set dstintf wan
  set srcaddr all
  set dstaddr {destination}
  set service ALL
  set schedule {schedule}
  set action accept
  set nat {nat}
  {extra}
 next
end
'''


def build_and_download(client, payload, data):
    response = generate_offline(client, payload, data)
    assert response.status_code == 200, response.get_json()
    result = response.get_json()
    request = {'source': payload['source'], 'artifact': result['artifact']}
    preview = client.post('/api/migration/command-preview', json=request)
    download = client.post('/api/migration/download', json=request)
    bundle = client.post('/api/migration/bundle', json=request)
    assert preview.status_code == download.status_code == bundle.status_code == 200
    assert preview.get_json()['commands'] == result['artifact']['commands']
    assert download.data == '\n'.join(result['artifact']['commands']).encode()
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        filename = next(name for name in archive.namelist() if name.endswith('.set'))
        assert archive.read(filename) == download.data
    return result


@pytest.mark.parametrize('intrazone', ['deny', None, 'allow'])
def test_intrazone_semantics_gate_signed_zone_and_policy_export(intrazone):
    setting = f'set intrazone {intrazone}' if intrazone else ''
    source = INTERFACES + f'''config system zone
 edit inside
  set interface lan1 lan2
  {setting}
 next
end
''' + policy(1, 'outbound', source='inside')
    client, payload = setup(None, source=source)
    data, payload = prepare_offline(client, payload)
    zone = next(row for row in data['draft']['configuration'] if row['source_name'] == 'inside')
    blocked = intrazone != 'allow'
    assert (zone['status'] != 'READY') == blocked
    if blocked:
        assert zone['blocking_reasons']
        assert generate_offline(client, payload, data, [zone['group_key']]).status_code == 409
    result = build_and_download(client, payload, data)
    assert any(' zone inside ' in command for command in result['artifact']['commands']) != blocked
    assert any('rules outbound ' in command for command in result['artifact']['commands']) != blocked
    assert any('address independent ' in command for command in result['artifact']['commands'])
    assert (result['plan_status'] == 'READY') != blocked


@pytest.mark.parametrize('disabled,disjoint', [(False, False), (True, False), (False, True)])
def test_no_nat_exception_gates_later_snat_and_owning_policy(disabled, disjoint):
    source = INTERFACES + policy(20, 'no-nat-first', destination='independent',
        extra='set status disable' if disabled else '') + policy(1, 'nat-later',
        source='lan2' if disjoint else 'lan1', nat='enable', extra='set ippool disable')
    client, payload = setup(None, source=source)
    data, payload = prepare_offline(client, payload)
    rows = [row for row in data['draft']['configuration'] if row['source_name'] == 'nat-later']
    assert {row['family'] for row in rows} == {'security_rule', 'nat_rule'}
    blocked = not disabled and not disjoint
    assert all((row['status'] != 'READY') == blocked for row in rows)
    if blocked:
        assert all(row['blocking_reasons'] for row in rows)
        assert generate_offline(client, payload, data, [row['group_key'] for row in rows]).status_code == 409
    result = build_and_download(client, payload, data)
    assert any('rulebase nat rules nat-later ' in command for command in result['artifact']['commands']) != blocked
    assert any('rulebase security rules nat-later ' in command for command in result['artifact']['commands']) != blocked
    assert any('address independent ' in command for command in result['artifact']['commands'])
    assert (result['plan_status'] == 'READY') != blocked


@pytest.mark.parametrize('schedule,blocked', [
    ('config firewall schedule onetime\n edit window\n set start 01:00 2026/12/25\n'
     ' set end 02:00 2026/12/25\n next\nend\n', False),
    ('config firewall schedule recurring\n edit window\n set day none\n'
     ' set start 08:00\n set end 17:00\n next\nend\n', True),
])
def test_native_schedules_are_converted_or_block_dependent_signed_exports(schedule, blocked):
    client, payload = setup(None, source=INTERFACES + schedule + policy(1, 'scheduled', schedule='window'))
    data, payload = prepare_offline(client, payload)
    row = next(row for row in data['draft']['configuration'] if row['family'] == 'schedule')
    assert (row['status'] != 'READY') == blocked
    if blocked:
        assert generate_offline(client, payload, data, [row['group_key']]).status_code == 409
    result = build_and_download(client, payload, data)
    if blocked:
        assert not any('schedule window ' in command or 'rules scheduled ' in command for command in result['artifact']['commands'])
    else:
        assert 'set vsys vsys1 schedule window schedule-type non-recurring [ 2026/12/25@01:00-2026/12/25@02:00 ]' in result['artifact']['commands']
        assert any('rules scheduled schedule window' in command for command in result['artifact']['commands'])
    assert (result['plan_status'] == 'READY') != blocked


def test_destination_evidence_cannot_promote_unrepresented_source_semantics():
    client, payload = setup(None, source=INTERFACES + policy(1, 'affected'))
    data, payload = prepare_offline(client, payload)
    target = {'source_text': '<config><devices><entry name="fw"/></devices></config>'}
    assert client.post('/api/migration/design/prepare', json={**payload, 'target_source': target}).status_code == 400
    assert generate_offline(client, {**payload, 'target_source': target}, data).status_code == 409


