from copy import deepcopy
import io
import pytest
from tests.web.migration_design_fixtures import SOURCE, TARGET, setup, prepare, allocate, approve

@pytest.mark.parametrize('legacy', ['mapping', 'decisions', 'decision_set', 'decision_document'])
def test_legacy_inputs_cannot_issue_executable_artifacts(legacy):
    client, payload = setup()
    data, payload = allocate(client, payload)
    document = payload.pop('decision_document')
    payload[legacy] = ({'vdoms': {'root': {'vsys': 'vsys1'}}} if legacy == 'mapping' else
                       document if legacy == 'decision_document' else {'decisions': document['decisions']})
    response = client.post('/api/migrate', json=payload)
    assert response.status_code == 400
    assert 'artifact' not in response.get_json()


def test_hostname_evidence_does_not_allow_live_candidate_preparation():
    client, payload = setup()
    data, payload = allocate(client, payload)
    payload['decision_document'] = approve(client, payload, data).get_json()['decision_document']
    artifact = client.post('/api/migrate', json=payload).get_json()['artifact']
    assert artifact['report']['plan_status'] == 'READY'
    assert artifact['report']['deployment_eligibility']['eligible'] is False
    assert 'Live deployment is unavailable' in artifact['report']['deployment_eligibility']['reason']


def test_serial_evidence_cannot_enable_retired_deployment():
    client, payload = setup(TARGET.replace('name="fw"', 'name="fw" serial="012345678901"'))
    data, payload = allocate(client, payload)
    payload['decision_document'] = approve(client, payload, data).get_json()['decision_document']
    payload['compact_response'] = True
    result = client.post('/api/migrate', json=payload).get_json()
    assert result['artifact']['report']['deployment_eligibility']['eligible'] is False

def test_conversion_settings_are_bound_to_approval_and_rechecked_at_export():
    client, payload = setup(None)
    data, payload = allocate(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT',
        'conversion_settings': {'target_model': 'PA-820', 'panos_version': '11.1'}})
    response = approve(client, payload, data)
    assert response.status_code == 200, response.get_json()
    approved = {**payload, 'decision_document': response.get_json()['decision_document']}
    assert client.post('/api/migrate', json=approved).status_code == 200
    changed = {**approved, 'conversion_settings': {'panos_version': '11.1'}}
    assert client.post('/api/migrate', json=changed).status_code == 400
    rebuilt = client.post('/api/migration/design/prepare', json=changed).get_json()
    assert not rebuilt['approval_readiness']['current']
    assert all(not row['approved'] for row in rebuilt['draft']['decisions'])

@pytest.mark.parametrize('settings', [{'target_model': 'guessed'}, {'panos_version': '99'},
    {'vpn_parameters': {'root/ipsec_phase1/site': {'psk': 'must-not-be-accepted'}}},
    {'existing_vpns': ['root/missing']}, {'excluded_interfaces': ['root/missing']},
    {'security_profiles': {'root/missing': 'unreviewed'}}])
def test_conversion_settings_reject_unsupported_fields_and_stale_source_identities(settings):
    client, payload = setup(None)
    response = client.post('/api/migration/design/prepare', json={**payload, 'workflow_mode': 'OFFLINE_EXPORT', 'conversion_settings': settings})
    assert response.status_code == 400

def test_offline_source_upload_approval_and_identical_exports():
    import hashlib
    import zipfile

    client, payload = setup(None)
    payload['workflow_mode'] = 'OFFLINE_EXPORT'
    data, payload = allocate(client, payload)
    assert data['draft']['context']['workflow_mode'] == 'OFFLINE_EXPORT'
    assert not data['draft']['destination_verified']
    assert all(row['review_state'] == 'PENDING' for row in data['decisions']['decisions'])
    assert not any(row['operation'] in {'REUSE', 'CONFIGURE'} for row in data['draft']['decisions'])
    assert client.post('/api/migrate', json=payload).status_code == 400
    approved = approve(client, payload, data)
    assert approved.status_code == 200, approved.get_json()
    payload['decision_document'] = approved.get_json()['decision_document']
    response = client.post('/api/migrate', json=payload)
    assert response.status_code == 200, response.get_json()
    plan = response.get_json()
    assert plan['plan_status'] == 'READY'
    assert plan['report']['readiness']['migration']['complete']
    assert not plan['report']['destination_verified']
    assert not plan['report']['deployment_eligibility']['eligible']
    assert plan['target_object_reuse'] == []
    assert any('units ethernet1/1.10 tag 10' in command for command in plan['commands'])
    artifact = plan['artifact']
    request = {'source': payload['source'], 'artifact': artifact}
    preview = client.post('/api/migration/command-preview', json=request)
    download = client.post('/api/migration/download', json=request)
    bundle = client.post('/api/migration/bundle', json=request)
    assert preview.status_code == download.status_code == bundle.status_code == 200
    expected = '\n'.join(plan['commands']).encode()
    assert download.data == expected
    assert hashlib.sha256(expected).hexdigest() == artifact['command_sha256']
    assert preview.get_json()['commands'] == plan['commands']
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        commands = next(name for name in archive.namelist() if name.endswith('.set'))
        assert archive.read(commands) == expected

def test_partial_approval_explains_supported_unselected_and_unsupported_items():
    source = SOURCE + '''config firewall address
edit another
set subnet 198.51.100.0 255.255.255.0
next
edit unsupported
set wildcard-fqdn *.example.com
next
end
'''
    client, payload = setup(None, source=source)
    payload['workflow_mode'] = 'OFFLINE_EXPORT'
    data, payload = prepare(client, payload)
    address = next(row for row in data['draft']['configuration'] if row['family'] == 'address' and row['source_name'] == 'net')
    approved = approve(client, payload, data, [address['group_key'], *address['dependencies']])
    assert approved.status_code == 200
    payload['decision_document'] = approved.get_json()['decision_document']
    result = client.post('/api/migrate', json={**payload, 'compact_response': True}).get_json()
    report = result['artifact']['report']
    addresses = {row['source_name']: row for row in report['items'] if row['source_object_type'] == 'address'}
    assert addresses['net']['export_category'] == 'INCLUDED'
    assert addresses['another']['export_category'] == 'NOT_APPROVED'
    assert addresses['unsupported']['export_category'] == 'UNSUPPORTED'
    assert addresses['another']['commands'] == addresses['unsupported']['commands'] == []
    assert sum(report['export_counts'].values()) == len(report['items'])
    assert len(result['artifact']['commands']) == 1
    downloaded = client.post('/api/migration/download', json={'artifact': result['artifact']})
    assert downloaded.status_code == 200
    assert downloaded.data.decode() == result['artifact']['commands'][0]


@pytest.mark.parametrize('change', ['mode', 'source', 'mapping', 'configuration'])
def test_offline_approval_rejects_changed_context(change):
    client, payload = setup(None)
    payload['workflow_mode'] = 'OFFLINE_EXPORT'
    data, payload = allocate(client, payload)
    payload['decision_document'] = approve(client, payload, data).get_json()['decision_document']
    if change == 'mode':
        payload['workflow_mode'] = 'DESTINATION_AWARE'
    elif change == 'source':
        payload['source'] = {**payload['source'], 'source_text': SOURCE.replace('192.0.2.0', '203.0.113.0')}
    elif change == 'mapping':
        payload['draft_overrides'] = {key: 'ethernet1/2' for key in payload['draft_overrides']}
    else:
        payload['service_name_overrides'] = {'root': {'new': 'changed'}}
    assert client.post('/api/migrate', json=payload).status_code == 400

@pytest.mark.parametrize('mode', ['', 'unknown', False, [], {}])
def test_invalid_workflow_mode_is_rejected(mode):
    client, payload = setup(None)
    assert client.post('/api/migration/design/prepare', json={**payload, 'workflow_mode': mode}).status_code == 400

@pytest.mark.parametrize('predecessor', ['unsupported', 'invalid', 'supported', 'disabled'])
def test_policy_predecessors_gate_signed_approval_and_all_exports(predecessor):
    import zipfile

    policies = 'config firewall policy\n'
    for policy_id, name, action in [(20, 'deny-first', 'deny'), (1, 'allow-later', 'accept'),
                                    (2, 'allow-third', 'accept')]:
        extra = ''
        address = 'all'
        if policy_id == 20:
            extra = ('set logtraffic utm\n' if predecessor in {'unsupported', 'disabled'} else '')
            if predecessor == 'disabled':
                extra += 'set status disable\n'
            if predecessor == 'invalid':
                address = 'missing'
        policies += (f'edit {policy_id}\nset name {name}\nset srcintf any\nset dstintf any\n'
                     f'set srcaddr {address}\nset dstaddr all\nset service ALL\n'
                     f'set schedule always\nset action {action}\n{extra}next\n')
    client, payload = setup(None, source=SOURCE + policies + 'end\n')
    data, payload = prepare(client, {**payload, 'workflow_mode': 'OFFLINE_EXPORT'})
    rules = {row['source_name']: row for row in data['draft']['configuration'] if row['family'] == 'security_rule'}
    first, later = rules['deny-first'], rules['allow-later']
    blocked = predecessor in {'unsupported', 'invalid'}
    assert (later['status'] != 'READY') == blocked
    if predecessor != 'disabled':
        assert first['group_key'] in later['dependencies']
    if blocked:
        assert any('deny-first' in reason for reason in later['blocking_reasons'])
    keys = [row['decision_key'] for row in data['draft']['decisions'] if row['status'] == 'READY'] + [
        row['group_key'] for row in data['draft']['configuration'] if row['status'] == 'READY']
    if predecessor != 'disabled':
        without_first = [key for key in keys if key != first['group_key']]
        assert approve(client, payload, data, list(dict.fromkeys(without_first + [later['group_key']]))).status_code == 409
    approved = approve(client, payload, data)
    assert approved.status_code == 200, approved.get_json()
    response = client.post('/api/migrate', json={**payload, 'decision_document': approved.get_json()['decision_document']})
    assert response.status_code == 200, response.get_json()
    result = response.get_json()
    for name in ('allow-later', 'allow-third'):
        assert any(f'rules {name} ' in command for command in result['commands']) != blocked
    assert any('address net ' in command for command in result['commands'])
    request = {'source': payload['source'], 'artifact': result['artifact']}
    preview = client.post('/api/migration/command-preview', json=request)
    download = client.post('/api/migration/download', json=request)
    bundle = client.post('/api/migration/bundle', json=request)
    assert preview.status_code == download.status_code == bundle.status_code == 200
    assert preview.get_json()['commands'] == result['commands']
    assert download.data == '\n'.join(result['commands']).encode()
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        filename = next(name for name in archive.namelist() if name.endswith('.set'))
        assert archive.read(filename) == download.data

def test_prepare_repeatable_no_authoritative_confirmation():
    client, payload = setup()
    data, payload = prepare(client, payload)
    again, _ = prepare(client, payload)
    assert again['draft'] == data['draft']
    assert all(row['review_state'] == 'PENDING' for row in data['decisions']['decisions'])
    assert 'commands' not in data['draft'] and 'artifact' not in data
    assert any(row['family'] == 'address' and row['status'] == 'READY' for row in data['draft']['configuration'])
    assert any(row['source_name'] == 'port1' and row['status'] == 'NEEDS_INPUT' for row in data['draft']['decisions'])
    port = next(row['decision_key'] for row in data['draft']['decisions']
                if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')
    route = next(row for row in data['draft']['configuration'] if row['family'] == 'static_route')
    assert port in route['dependencies']

@pytest.mark.parametrize('change', ['role', 'override', 'selection', 'parent'])
def test_approval_rejects_forged_stale_and_incomplete_selection_atomically(change):
    client, payload = setup()
    data, payload = allocate(client, payload)
    if change == 'role':
        payload['reference_role'] = 'TEMPLATE'
    elif change == 'override':
        payload['draft_overrides'] = {key: 'ethernet1/2' for key in payload['draft_overrides']}
    elif change == 'parent':
        payload['decision_document']['decisions'][0]['value'] = 'changed'
        payload['decision_document']['decisions'][0]['review_state'] = 'CONFIRMED'
    groups = None
    if change == 'selection':
        groups = [next(row['decision_key'] for row in data['draft']['decisions'] if row['source_name'] == 'vlan10')]
    response = approve(client, payload, data, groups)
    assert response.status_code == 409, response.get_json()


def test_signed_draft_cannot_be_deployed_and_unsigned_operations_cannot_render():
    client, payload = setup()
    data, payload = allocate(client, payload)
    response = client.post('/api/migration/command-preview', json={'artifact': data['draft']})
    assert response.status_code == 400
    row = payload['decision_document']['decisions'][0]
    row.update(value='vsys1', review_state='CONFIRMED', approved_operation='CREATE')
    assert client.post('/api/migrate', json=payload).status_code == 400


def test_template_and_source_only_cannot_establish_destination_reuse():
    for target, role in [(TARGET, 'TEMPLATE'), (None, None)]:
        client, payload = setup(target, role)
        data, payload = allocate(client, payload)
        assert not data['draft']['destination_verified']
        assert all(row['operation'] != 'REUSE' for row in data['draft']['decisions'])
        assert any(row['code'] == 'DESTINATION_UNVERIFIED' for row in data['draft']['findings'])


def test_changed_approved_parent_and_reference_invalidate_approval():
    client, payload = setup()
    data, payload = allocate(client, payload)
    response = approve(client, payload, data)
    assert response.status_code == 200, response.get_json()
    payload['decision_document'] = response.get_json()['decision_document']
    changed = deepcopy(payload)
    changed['reference_role'] = 'TEMPLATE'
    assert client.post('/api/migrate', json=changed).status_code == 400
    data, _ = prepare(client, changed)
    assert 'design_approval' not in data['decision_document']
    assert not any(row['approved_operation'] for row in data['decisions']['decisions'])
    row = next(row for row in payload['decision_document']['decisions'] if row['source_name'] == 'port1')
    row['value'] = 'ethernet1/2'
    assert client.post('/api/migrate', json=payload).status_code == 400


def test_partial_group_approval_keeps_the_boundary():
    client, payload = setup()
    data, payload = allocate(client, payload)
    scope = next(row['decision_key'] for row in data['draft']['decisions'] if row['target_field'] == 'vsys')
    address = next(row['group_key'] for row in data['draft']['configuration'] if row['family'] == 'address')
    response = approve(client, payload, data, [scope, address])
    assert response.status_code == 200, response.get_json()
    document = response.get_json()['decision_document']
    partial = client.post('/api/migrate', json={**payload, 'decision_document': document}).get_json()
    assert partial['plan_status'] != 'READY'
    assert partial['commands'] == ['set vsys vsys1 address net ip-netmask 192.0.2.0/24']
    data, payload = prepare(client, {**payload, 'decision_document': document})
    remaining = [row['decision_key'] for row in data['draft']['decisions'] if row['status'] == 'READY' and not row['approved']]
    remaining += [row['group_key'] for row in data['draft']['configuration'] if row['status'] == 'READY' and row['group_key'] != address]
    response = approve(client, payload, data, remaining)
    assert response.status_code == 200, response.get_json()
    final = client.post('/api/migrate', json={**payload, 'decision_document': response.get_json()['decision_document']})
    assert final.get_json()['plan_status'] == 'READY', final.get_json()

def test_manual_interface_edit_revokes_operations_without_losing_allocations():
    client, payload = setup()
    data, payload = allocate(client, payload)
    response = approve(client, payload, data)
    payload['decision_document'] = response.get_json()['decision_document']
    data, payload = prepare(client, payload)
    interface = next(row for row in data['decisions']['decisions']
                     if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')
    response = client.post('/api/migration/interfaces/confirm', json={**payload,
        'selections': [{'decision_key': interface['key'], 'value': interface['value']}],
        'reviewed_target_evidence': data['target_evidence']})
    assert response.status_code == 200, response.get_json()
    document = response.get_json()['decision_document']
    assert document['draft_required']
    assert 'design_approval' not in document
    assert not any(row['approved_operation'] or row['approval_context'] for row in document['decisions'])
    assert client.post('/api/migrate', json={**payload, 'decision_document': document}).status_code == 400
    refreshed, payload = prepare(client, {**payload, 'decision_document': document})
    assert next(row['value'] for row in refreshed['decisions']['decisions'] if row['key'] == interface['key']) == interface['value']
    approved = approve(client, payload, refreshed)
    assert approved.status_code == 200, approved.get_json()
    assert client.post('/api/migrate', json={**payload,
        'decision_document': approved.get_json()['decision_document']}).get_json()['plan_status'] == 'READY'


def test_template_manual_allocation_survives_refresh_without_destination_provenance():
    client, payload = setup(role='TEMPLATE')
    data, payload = allocate(client, payload)
    interface = next(row for row in data['decisions']['decisions']
                     if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')
    selection = {'decision_key': interface['key'], 'value': 'ethernet1/1'}
    response = client.post('/api/migration/interfaces/confirm', json={**payload,
        'selections': [selection], 'reviewed_target_evidence': data['target_evidence']})
    assert response.status_code == 200, response.get_json()
    document = response.get_json()['decision_document']
    row = next(row for row in document['decisions'] if row['key'] == interface['key'])
    assert row['evidence_type'] == 'MANUAL'
    assert row['evidence_target_digest'] is None and row['evidence_target_device'] is None
    refreshed, _ = prepare(client, {**payload, 'decision_document': document})
    assert next(row['value'] for row in refreshed['decisions']['decisions'] if row['key'] == interface['key']) == 'ethernet1/1'
    assert not refreshed['draft']['destination_verified']
    stale = {**data['target_evidence'], 'config_digest': 'changed'}
    assert client.post('/api/migration/interfaces/confirm', json={**payload,
        'selections': [selection], 'reviewed_target_evidence': stale}).status_code == 400


def test_proposal_edit_after_approval_requires_reapproval_and_keeps_new_value():
    client, payload = setup()
    data, payload = allocate(client, payload)
    payload['decision_document'] = approve(client, payload, data).get_json()['decision_document']
    zone = next(row['decision_key'] for row in data['draft']['decisions'] if row['target_field'] == 'target_zone')
    data, payload = prepare(client, {**payload, 'draft_overrides': {**payload['draft_overrides'], zone: 'new-zone'}})
    assert 'design_approval' not in data['decision_document']
    assert next(row['proposed_value'] for row in data['draft']['decisions'] if row['decision_key'] == zone) == 'new-zone'
    assert client.post('/api/migrate', json=payload).status_code == 400
    response = approve(client, payload, data)
    assert response.status_code == 200, response.get_json()
    plan = client.post('/api/migrate', json={**payload, 'decision_document': response.get_json()['decision_document']})
    assert plan.status_code == 200, plan.get_json()
    assert any('zone new-zone' in command for command in plan.get_json()['commands'])


@pytest.mark.parametrize('change', ['unsigned', 'role'])
def test_manual_confirmation_cannot_launder_invalid_design_approval(change):
    client, payload = setup()
    data, payload = allocate(client, payload)
    payload['decision_document'] = approve(client, payload, data).get_json()['decision_document']
    interface = next(row for row in payload['decision_document']['decisions']
                     if row['source_name'] == 'port1' and row['target_field'] == 'target_interface')
    if change == 'unsigned':
        payload['decision_document'].pop('design_approval')
    else:
        payload['reference_role'] = 'UNKNOWN'
    response = client.post('/api/migration/interfaces/confirm', json={**payload,
        'selections': [{'decision_key': interface['key'], 'value': interface['value']}],
        'reviewed_target_evidence': data['target_evidence']})
    assert response.status_code == 400, response.get_json()

def test_pre_artifact_readiness_never_authorizes_a_template():
    client, payload = setup(role='TEMPLATE')
    data, _ = prepare(client, payload)
    readiness = data['draft']['readiness']['deployment']
    assert readiness == {'eligible': False, 'reason': 'Live deployment is unavailable'}


def test_offline_workspace_reuses_prepared_draft_and_rejects_stale_digest(monkeypatch):
    from fwmigrate.application.migration.design import MigrationDesignService

    client, payload = setup(None)
    payload.update(workflow_mode="OFFLINE_EXPORT", workspace_review=True)
    calls = []
    original = MigrationDesignService.build_deterministic_state

    def counted(self, *args, **kwargs):
        calls.append(1)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(MigrationDesignService, "build_deterministic_state", counted)
    data, payload = prepare(client, payload)
    assert len(calls) == 1
    assert set(data) == {"success", "source_digest", "decisions", "decision_document", "draft"}
    payload.update(draft_overrides=data["draft"]["context"]["overrides"],
                   service_name_overrides=data["draft"]["context"]["service_names"],
                   conversion_settings=data["draft"]["context"].get("conversion_settings", {}))
    approved = approve(client, payload, data)
    assert approved.status_code == 200, approved.get_json()
    assert len(calls) == 1
    stale = {**data, "draft": {**data["draft"], "digest": "stale"}}
    assert approve(client, payload, stale).status_code == 409
    assert len(calls) == 1
    assert client.post("/api/migrate", json={
        **payload, "decision_document": approved.get_json()["decision_document"],
    }).status_code == 200


def test_compact_offline_draft_matches_complete_review():
    client, payload = setup(None)
    options = {**payload, "workflow_mode": "OFFLINE_EXPORT"}
    full = client.post("/api/migration/design/prepare", json=options)
    compact = client.post("/api/migration/design/prepare", json={**options, "workspace_review": True})
    assert full.status_code == compact.status_code == 200
    full, compact = full.get_json(), compact.get_json()
    assert compact["draft"] == full["draft"]
    assert compact["decision_document"] == full["decision_document"]
    assert compact["decisions"] == full["decisions"]


def test_services_scope_skips_traffic_planners_and_reuses_approved_plan(monkeypatch):
    from fwmigrate.conversion.fortigate_to_palo_alto import planner, pipeline
    from fwmigrate.application.migration import review
    from fwmigrate.conversion.fortigate_to_palo_alto.design import deterministic
    from fwmigrate.conversion.fortigate_to_palo_alto.application import review as pair_review
    from fwmigrate.conversion.fortigate_to_palo_alto.rendering import renderer
    from fwmigrate.conversion.fortigate_to_palo_alto.design.draft import PANMigrationDraft

    source = SOURCE + """config firewall service custom
    edit "SVC-HTTPS"
        set tcp-portrange 8443
    next
end
"""
    client, payload = setup(None, source=source)
    payload.update(workflow_mode="OFFLINE_EXPORT", workspace_review=True,
                   conversion_settings={"planning_scope": "services"})
    calls = []
    original = planner.FortiGateToPaloAltoPlanner.plan

    def counted(self, *args, **kwargs):
        calls.append(1)
        return original(self, *args, **kwargs)

    def forbidden(*args, **kwargs):
        pytest.fail("Unrelated planner or full analysis clone invoked")

    monkeypatch.setattr(planner.FortiGateToPaloAltoPlanner, "plan", counted)
    for name in ("plan_addresses", "plan_interfaces", "plan_topology", "plan_routes",
                 "plan_dhcp", "plan_policies", "plan_nat", "plan_vpn_crypto"):
        monkeypatch.setattr(planner, name, forbidden)
    monkeypatch.setattr(review, "clone_analysis", forbidden)
    monkeypatch.setattr(pair_review, "build_review_evidence", forbidden)
    for name in ("validate_vpn_parameters", "inspection_design_groups", "interface_consumers",
                 "site_to_site_phase1", "validate_source_interfaces", "vpn_parameter_requirements",
                 "management_profile_groups", "policy_identity_groups", "interface_scope_suggestions"):
        monkeypatch.setattr(deterministic, name, forbidden)
    data, payload = prepare(client, payload)
    assert len(calls) == 1
    draft = data["draft"]
    assert {row["target_field"] for row in draft["decisions"]} == {"vsys"}
    assert all(row["family"] in {"service", "service_group", "source_sections"} for row in draft["configuration"])
    assert any(row["source_name"] == "SVC-HTTPS" and row["status"] == "READY" for row in draft["configuration"])
    assert any(row["source_name"] == "Outside selected Services scope" for row in draft["configuration"])
    original_validate = renderer.validate_plan
    original_serialize = PANMigrationDraft.to_dict
    original_coverage = pipeline.build_migration_coverage
    monkeypatch.setattr(pipeline, "build_migration_coverage", forbidden)
    monkeypatch.setattr(renderer, "validate_plan", forbidden)
    monkeypatch.setattr(PANMigrationDraft, "to_dict", forbidden)
    payload.update(draft_overrides=draft["context"]["overrides"],
                   service_name_overrides=draft["context"]["service_names"])
    result = approve(client, payload, data)
    assert result.status_code == 200, result.get_json()
    assert len(calls) == 1
    document = result.get_json()["decision_document"]
    built = client.post("/api/migrate", json={**payload, "decision_document": document})
    assert built.status_code == 200, built.get_json()
    assert len(calls) == 1
    artifact = built.get_json()
    assert artifact["plan_status"] == "READY"
    assert artifact["report"]["readiness"]["migration"] == {"complete": False, "scope_complete": True}
    assert any("SVC-HTTPS" in command and "8443" in command for command in artifact["commands"])
    assert all(" service " in command or " service-group " in command for command in artifact["commands"])
    assert client.post("/api/migrate", json={**payload, "decision_document": document,
                                            "conversion_settings": {"planning_scope": "full"}}).status_code == 400
    # Cache eviction must fall back to authoritative scoped planning, not to
    # trusting the caller's draft or claiming a complete migration.
    monkeypatch.setattr(renderer, "validate_plan", original_validate)
    monkeypatch.setattr(PANMigrationDraft, "to_dict", original_serialize)
    monkeypatch.setattr(pipeline, "build_migration_coverage", original_coverage)
    client.application.extensions["analysis_cache"].release_derived()
    again = client.post("/api/migrate", json={**payload, "decision_document": document})
    assert again.status_code == 200, again.get_json()
    assert len(calls) == 2
    assert again.get_json()["commands"] == artifact["commands"]


def test_offline_generate_uses_authoritative_review_and_rejects_modified_selection():
    client, payload = setup(None)
    payload.update(workflow_mode="OFFLINE_EXPORT", workspace_review=True)
    original_inputs = dict(payload)
    data, _ = prepare(client, payload)
    draft = data["draft"]
    selected = [row["decision_key"] for row in draft["decisions"] if row["status"] == "READY"]
    selected += [row["group_key"] for row in draft["configuration"] if row["status"] == "READY"]
    generation = {**original_inputs, "draft_digest": draft["digest"], "selected_groups": selected}
    assert client.post("/api/migration/design/generate", json={**generation, "draft_digest": "stale"}).status_code == 409
    assert client.post("/api/migration/design/generate", json={**generation, "selected_groups": ["unknown"]}).status_code == 409
    assert client.post("/api/migration/design/generate", json={**generation, "decision_document": {}}).status_code == 409
    response = client.post("/api/migration/design/generate", json=generation)
    assert response.status_code == 200, response.get_json()
    assert response.get_json()["artifact"]["commands"]
    assert response.get_json()["artifact"]["report"]["workflow_mode"] == "OFFLINE_EXPORT"


def test_objects_scope_skips_network_planners_and_exports_only_objects(monkeypatch):
    from fwmigrate.conversion.fortigate_to_palo_alto import planner
    from fwmigrate.conversion.fortigate_to_palo_alto.design import graph

    def forbidden(*args, **kwargs):
        pytest.fail("Object-only preparation invoked unrelated network planning")

    for name in ("plan_interfaces", "plan_topology", "plan_routes", "plan_dhcp",
                 "plan_policies", "plan_nat", "plan_vpn_crypto", "plan_management_profiles"):
        monkeypatch.setattr(planner, name, forbidden)
    monkeypatch.setattr(graph, "aggregate_member_owners", forbidden)
    client, payload = setup(None)
    payload.update(workflow_mode="OFFLINE_EXPORT", workspace_review=True,
                   conversion_settings={"planning_scope": "objects"})
    data, _ = prepare(client, payload)
    draft = data["draft"]
    assert {row["target_field"] for row in draft["decisions"]} == {"vsys"}
    assert all(row["family"] in {"address", "address_group", "service", "service_group", "source_sections",
                                  "wildcard_fqdns", "address6_templates"}
               for row in draft["configuration"])
    assert any(row["source_name"] == "Outside selected Objects scope" and row["scope_excluded"]
               for row in draft["configuration"])
    groups = [row["decision_key"] for row in draft["decisions"] if row["status"] == "READY"]
    groups += [row["group_key"] for row in draft["configuration"] if row["status"] == "READY"]
    response = client.post("/api/migration/design/generate", json={**payload,
        "draft_digest": draft["digest"], "selected_groups": groups})
    assert response.status_code == 200, response.get_json()
    artifact = response.get_json()["artifact"]
    assert artifact["commands"]
    assert all(any(f" {kind} " in cmd for kind in ("address", "address-group", "service", "service-group"))
               for cmd in artifact["commands"])
    assert artifact["report"]["readiness"]["migration"]["complete"] is False


def test_compact_offline_review_contains_only_authoritative_draft():
    client, payload = setup(None)
    payload.update(workflow_mode="OFFLINE_EXPORT", workspace_review=True, compact_review=True)
    result = client.post("/api/migration/design/prepare", json=payload)
    assert result.status_code == 200, result.get_json()
    data = result.get_json()
    assert set(data) == {"success", "source_digest", "draft"}
    draft = data["draft"]
    assert draft["decisions"]
    assert draft["configuration"]
    legacy = client.post("/api/migration/design/prepare", json={**payload, "compact_review": False}).get_json()
    assert legacy["draft"] == draft
    assert legacy["decision_document"]


def test_compact_selective_generation_preserves_reviewed_plan_without_replanning(monkeypatch):
    from fwmigrate.conversion.fortigate_to_palo_alto import planner
    from fwmigrate.conversion.fortigate_to_palo_alto.rendering import renderer
    client, payload = setup(None)
    payload.update(workflow_mode="OFFLINE_EXPORT", workspace_review=True, compact_review=True)
    response = client.post("/api/migration/design/prepare", json=payload)
    assert response.status_code == 200, response.get_json()
    draft = response.get_json()["draft"]
    address = next(row for row in draft["configuration"]
                   if row["source_name"] == "net" and row["family"] == "address")
    assert address["status"] == "READY"
    assert any(row["target_field"] == "virtual_router" for row in draft["decisions"])
    selected = [address["group_key"], *address["dependencies"]]

    def forbidden(*args, **kwargs):
        pytest.fail("Selective export reconstructed an already validated plan")

    monkeypatch.setattr(planner.FortiGateToPaloAltoPlanner, "plan", forbidden)
    monkeypatch.setattr(renderer, "validate_plan", forbidden)
    response = client.post("/api/migration/design/generate", json={**payload,
        "draft_digest": draft["digest"], "selected_groups": selected})
    assert response.status_code == 200, response.get_json()
    result = response.get_json()
    assert result["artifact"]["commands"] == ["set vsys vsys1 address net ip-netmask 192.0.2.0/24"]
    assert result["plan_status"] != "READY"


def test_compact_generation_does_not_rebuild_decisions_or_roundtrip_approval(monkeypatch):
    from fwmigrate.application.migration.approval import MigrationApprovalService
    from fwmigrate.conversion.fortigate_to_palo_alto import pipeline
    from fwmigrate.conversion.fortigate_to_palo_alto import application as pair_app

    client, payload = setup(None)
    payload.update(workflow_mode="OFFLINE_EXPORT", workspace_review=True, compact_review=True)
    draft = client.post("/api/migration/design/prepare", json=payload).get_json()["draft"]
    selected = [row["decision_key"] for row in draft["decisions"] if row["status"] == "READY"]
    selected += [row["group_key"] for row in draft["configuration"] if row["status"] == "READY"]

    def forbidden(*args, **kwargs):
        pytest.fail("Generation round-tripped a server-owned approval or rebuilt decisions")

    monkeypatch.setattr(MigrationApprovalService, "validate_reviewed_design_document", forbidden)
    monkeypatch.setattr(pair_app, "load_decision_document", forbidden)
    monkeypatch.setattr(pipeline, "build_decision_set", forbidden)
    response = client.post("/api/migration/design/generate", json={**payload,
        "draft_digest": draft["digest"], "selected_groups": selected})
    assert response.status_code == 200, response.get_json()
    artifact = response.get_json()["artifact"]
    assert artifact["commands"]
    assert artifact["decision_document"]["design_approval"]["draft_digest"] == draft["digest"]
    assert client.post("/api/migration/download", json={"artifact": artifact}).status_code == 200
