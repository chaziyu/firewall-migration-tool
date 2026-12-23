"""Shared synthetic fixtures for route regressions."""
import io
from fwmigrate.web import create_app

SOURCE = '''config system interface
    edit "port1"
        set type physical
        set ip 192.0.2.1 255.255.255.0
    next
    edit "vlan10"
        set interface "port1"
        set vlanid 10
        set ip 198.51.100.1 255.255.255.0
    next
end
config firewall address
    edit "net"
        set subnet 192.0.2.0 255.255.255.0
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 192.0.2.254
        set device "port1"
    next
end
'''

TARGET = '''<config><devices><entry name="fw"><network><interface><ethernet>
<entry name="ethernet1/1"><layer3/></entry></ethernet></interface></network>
<vsys><entry name="vsys1"/></vsys></entry></devices></config>'''


def setup(target=TARGET, role='DESTINATION', source=SOURCE):
    client = create_app({'TESTING': True, 'WEB_MODE': 'local', 'WORKSPACE_SIGNING_KEY': 'd' * 32}).test_client()
    def upload(text, vendor, name):
        result = client.post('/api/preview', data={'source_vendor': vendor,
            'file': (io.BytesIO(text.encode()), name)}, content_type='multipart/form-data')
        assert result.status_code == 200, result.get_json()
        return result.get_json()['source_evidence']
    payload = {'source': upload(source, 'fortigate', 'source.conf')}
    if target is not None:
        payload.update(target_source=upload(target, 'palo_alto', 'target.xml'), reference_role=role)
    return client, payload

def prepare(client, payload):
    response = client.post('/api/migration/design/prepare', json=payload)
    assert response.status_code == 200, response.get_json()
    data = response.get_json()
    return data, {**payload, 'decision_document': data['decision_document']}

def allocate(client, payload):
    data, payload = prepare(client, payload)
    key = next(row['decision_key'] for row in data['draft']['decisions']
               if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')
    return prepare(client, {**payload, 'draft_overrides': {key: 'ethernet1/1'}})

def approve(client, payload, data, groups=None):
    draft = data['draft']
    keys = groups if groups is not None else [row['decision_key'] for row in draft['decisions'] if row['status'] == 'READY'] + [
        row['group_key'] for row in draft['configuration'] if row['status'] == 'READY']
    return client.post('/api/migration/design/approve', json={**payload, 'draft': draft,
        'draft_digest': draft['digest'], 'selected_groups': keys})
