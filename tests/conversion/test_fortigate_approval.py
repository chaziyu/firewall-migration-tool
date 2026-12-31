import pytest

from fwmigrate.conversion.fortigate_to_palo_alto.approval import approve_plan
from fwmigrate.conversion.fortigate_to_palo_alto.models import (
    PANMigrationPlan, PANMigrationStatus, PlannedAddress, PlannedAddressGroup,
)
from fwmigrate.conversion.fortigate_to_palo_alto.plan_dependencies import item_key
from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
from fwmigrate.conversion.fortigate_to_palo_alto.target.plan_validation import PANRenderDisposition


def test_approval_blocks_dependents_and_keeps_independent_objects():
    common = dict(source_vdom='root', target_vsys='vsys1', status=PANMigrationStatus.SUPPORTED)
    address = PlannedAddress(**common, source_kind='address', source_object_type='address',
                             source_name='a', target_name='a', address_type='ip-netmask', value='10.0.0.1/32')
    independent = PlannedAddress(**common, source_kind='address', source_object_type='address',
                                 source_name='b', target_name='b', address_type='ip-netmask', value='10.0.0.2/32')
    group = PlannedAddressGroup(**common, source_kind='address_group', source_object_type='address_group',
                                source_name='g', target_name='g', members=('a',))
    plan = PANMigrationPlan(addresses=(address, independent), address_groups=(group,))
    approved = approve_plan(plan, dispositions={item_key(address): PANRenderDisposition.BLOCK})
    assert approved.dispositions[item_key(group)] is PANRenderDisposition.BLOCK
    assert approved.dispositions[item_key(independent)] is PANRenderDisposition.CREATE
    with pytest.raises(TypeError):
        approved.dispositions[item_key(group)] = PANRenderDisposition.CREATE
    rendered, _ = PANSetRenderer()._render_approved(approved)
    assert any('address b ' in command for command in rendered.commands)
    assert not any('address-group g ' in command or 'address a ' in command for command in rendered.commands)


def test_public_renderer_rejects_mismatched_validation():
    first = PANMigrationPlan()
    second = PANMigrationPlan(issues=())
    validation = approve_plan(first).validation
    # Equal empty plans have equivalent validation; a different plan must fail.
    from dataclasses import replace
    from fwmigrate.conversion.fortigate_to_palo_alto.models import MigrationIssue
    second = replace(second, issues=(MigrationIssue('test', 'different plan'),))
    with pytest.raises(ValueError, match='validation result does not match'):
        PANSetRenderer().render(second, validation)
