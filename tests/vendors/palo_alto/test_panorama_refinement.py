from io import BytesIO
import json

from openpyxl import load_workbook
import pytest

from fwmigrate.vendors.palo_alto.sanitization import sanitize_panos_value
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


SOURCE = """<config version="10.1.0"><devices><entry name="panorama">
  <device-group><entry name="child">
    <parent-dg>parent</parent-dg><devices><entry name="SERIAL"><vsys><entry name="vsys1"/></vsys></entry></devices>
    <reference-templates><member>T2</member><member>T1</member></reference-templates>
    <authorization-code>synthetic-authorization-secret</authorization-code>
    <pre-rulebase><security><rules><entry name="targeted">
      <action>allow</action><target><negate>no</negate>
        <devices><entry name="SERIAL"><vsys><entry name="vsys1"/></vsys></entry></devices>
        <tags><member>tag-a</member></tags><future-target>retain</future-target>
      </target></entry></rules></security></pre-rulebase>
  </entry></device-group>
  <template-stack><entry name="stack"><templates><member>T2</member><member>T1</member></templates>
    <devices><entry name="SERIAL"><vsys><entry name="vsys1"/></vsys></entry></devices>
  </entry></template-stack>
  <template><entry name="T1"><config><devices><entry name="localhost.localdomain">
    <network><interface><aggregate-ethernet><entry name="ae1"><layer3>
      <lacp><enable>yes</enable><transmission-rate>fast</transmission-rate>
        <high-availability><passive-pre-negotiation>yes</passive-pre-negotiation></high-availability>
      </lacp><units><entry name="ae1.10"><tag>10</tag><ipv6><neighbor-discovery>
        <router-advertisement><enable>yes</enable><future-ra>retain</future-ra></router-advertisement>
      </neighbor-discovery></ipv6></entry></units>
    </layer3></entry></aggregate-ethernet>
    <ethernet><entry name="ethernet1/1"><virtual-wire><lldp><enable>no</enable></lldp></virtual-wire></entry></ethernet>
    </interface></network>
    <deviceconfig><setting><config><rematch>yes</rematch></config><gtp>no</gtp><sctp>yes</sctp></setting></deviceconfig>
    <mgt-config><users><entry name="admin"><phash>synthetic-password-hash</phash></entry></users>
      <password-complexity/></mgt-config>
    <vsys><entry name="vsys1"><user-id-collector><setting/></user-id-collector>
      <server-profile><tacplus><entry name="tac"><use-single-connection>yes</use-single-connection></entry></tacplus></server-profile>
    </entry></vsys>
  </entry></devices></config></entry></template>
</entry></devices></config>"""


def test_refined_fields_and_scope_preserve_source_evidence():
    config = build_panos_config(SOURCE)
    scopes = {(item.kind, item.name): item for item in config.panorama.scopes}
    group = scopes["device_group", "child"]
    assert group.parent_device_group == "parent"
    assert group.devices[0].name == "SERIAL"
    assert group.devices[0].vsys[0].name == "vsys1"
    assert group.reference_templates == ["T2", "T1"]
    assert group.authorization_code_configured is True
    assert scopes["template_stack", "stack"].templates == ["T2", "T1"]
    rule = config.firewall.security_rules[0]
    assert rule.target.negate == "no"
    assert rule.target.devices[0].vsys == ["vsys1"]
    assert rule.target.tags == ["tag-a"]
    assert rule.target.raw_extra == {"future-target": "retain"}
    aggregate = next(item for item in config.network.interfaces if item.name == "ae1")
    assert aggregate.lacp.model_dump() == {"enable": "yes", "transmission_rate": "fast", "passive_pre_negotiation": "yes"}
    assert config.network.interface_units[0].ipv6_router_advertisement_enable == "yes"
    assert "future-ra" in str(config.network.interface_units[0].raw_extra)
    assert next(item for item in config.network.interfaces if item.name == "ethernet1/1").lldp_enable == "no"
    assert config.system.device_setup_settings[0].rematch_sessions == "yes"
    assert (config.system.device_setup_settings[0].gtp, config.system.device_setup_settings[0].sctp) == ("no", "yes")
    assert config.identity.tacplus_server_profiles[0].use_single_connection == "yes"
    assert config.system.administrators[0].password_configured is True
    assert config.system.password_complexities and config.identity.user_id_settings
    payload = config.model_dump_json()
    assert "synthetic-authorization-secret" not in payload
    assert "synthetic-password-hash" not in payload
    assert all("synthetic-authorization-secret" not in record.raw_xml for record in config.source_inventory)
    assert all("synthetic-password-hash" not in record.raw_xml for record in config.source_inventory)


def test_template_stack_assignment_index_uses_device_membership_and_priority_order():
    from fwmigrate.vendors.palo_alto.relationships.scopes import (
        assigned_template_stack_identities,
        build_scope_hierarchy,
    )
    from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity

    config = build_panos_config(SOURCE)
    managed = next(scope for scope in config.scopes if scope.kind == "vsys" and scope.device_serial == "SERIAL")
    stack = next(scope for scope in config.panorama.scopes if scope.kind == "template_stack")
    hierarchy = build_scope_hierarchy(config.scopes, config.panorama.scopes)

    assigned = assigned_template_stack_identities(managed, hierarchy)
    assert assigned == (pan_scope_identity(stack.scope),)
    assert hierarchy.templates_by_stack[assigned[0]] == ("T2", "T1")


@pytest.mark.parametrize("profile", ["full", "fast"])
def test_refined_fields_reach_preview_and_excel(profile):
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(SOURCE)
    preview = reporter.build_preview(analysis)
    assert len(preview["sections"]["panorama_scopes"]) == 3
    assert preview["sections"]["panorama_scopes"][0]["authorization_code_configured"] is True
    assert "synthetic-authorization-secret" not in json.dumps(preview, default=str)
    output = BytesIO()
    reporter.export_excel(analysis, output, profile=profile)
    output.seek(0)
    workbook = load_workbook(output, read_only=True, data_only=True)

    def rows(sheet):
        values = list(workbook[sheet].values)
        return [dict(zip(values[2], row)) for row in values[3:]]

    group = next(row for row in rows("Panorama Scopes") if row["Name"] == "child")
    assert group["Authorization Code Configured"] is True
    assert json.loads(group["Devices"])[0]["vsys"][0]["name"] == "vsys1"
    rule = next(row for row in rows("Security Policies") if row["Name"] == "targeted")
    assert rule["Target Negate"] == "no"
    assert json.loads(rule["Target Devices"])[0]["vsys"] == ["vsys1"]
    interfaces = {row["Name"]: row for row in rows("Interfaces")}
    assert interfaces["ae1.10"]["IPv6 Router Advertisement Enabled"] == "yes"
    assert "fast" in interfaces["ae1"]["LACP"]
    assert rows("Device Setup")[0]["Rematch Sessions"] == "yes"
    assert rows("TACACS+ Server Profiles")[0]["Use Single Connection"] == "yes"
    for sheet in workbook:
        for row in sheet.values:
            assert all("synthetic-authorization-secret" not in str(value)
                       and "synthetic-password-hash" not in str(value) for value in row)
    workbook.close()


def test_authorization_code_redaction_preserves_empty_value():
    assert sanitize_panos_value("authorization-code", "") == ""
    assert sanitize_panos_value("authorization_code", "synthetic-secret") == "[REDACTED]"


def test_malformed_target_and_interface_settings_remain_in_source_evidence():
    source = """<config><shared><pre-rulebase><security><rules><entry name="r">
      <target><negate><unexpected>retain</unexpected></negate><devices><member>retain</member></devices></target>
      </entry></rules></security></pre-rulebase></shared><devices><entry name="fw"><network><interface>
      <aggregate-ethernet><entry name="ae1"><layer3><lacp><enable><future>retain</future></enable></lacp></layer3></entry></aggregate-ethernet>
      </interface></network></entry></devices></config>"""
    config = build_panos_config(source)
    assert "retain" in str(config.firewall.security_rules[0].target.raw_extra)
    assert "retain" in str(config.network.interfaces[0].raw_extra)
    assert config.network.interfaces[0].lacp is None


def test_duplicate_rematch_is_not_resolved_to_an_arbitrary_value():
    source = """<config><devices><entry name="fw"><deviceconfig><setting>
      <config><rematch>yes</rematch><rematch>no</rematch></config>
      </setting></deviceconfig></entry></devices></config>"""
    setting = build_panos_config(source).system.device_setup_settings[0]
    assert setting.rematch_sessions is None
    assert setting.config is not None


def test_hierarchy_assignment_lookup_is_read_only_and_requires_unique_owner():
    from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
    from fwmigrate.vendors.palo_alto.relationships.scopes import assigned_device_group_identity, build_scope_hierarchy

    first = PANSourceScope(kind="device-group", name="branch", device_serial="PAN-A")
    second = PANSourceScope(kind="device-group", name="branch", device_serial="PAN-B")
    hierarchy = build_scope_hierarchy([first, second])
    with pytest.raises(TypeError):
        hierarchy.parents[pan_scope_identity(first)] = None

    unknown_owner = PANSourceScope(kind="vsys", name="vsys1", device_group="branch")
    assert assigned_device_group_identity(unknown_owner, hierarchy) is None
    explicit_owner = PANSourceScope(kind="vsys", name="vsys1", device_serial="PAN-A", device_group="branch")
    assert assigned_device_group_identity(explicit_owner, hierarchy) == pan_scope_identity(first)


def test_incomplete_device_group_chains_do_not_expose_partial_ancestors():
    from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
    from fwmigrate.vendors.palo_alto.relationships.scopes import build_scope_hierarchy

    scopes = [
        PANSourceScope(kind="device-group", name="a", parent_device_group="b"),
        PANSourceScope(kind="device-group", name="b", parent_device_group="a"),
        PANSourceScope(kind="device-group", name="child", parent_device_group="a"),
    ]
    hierarchy = build_scope_hierarchy(scopes)
    assert hierarchy.issues
    assert all(hierarchy.ancestors_of(pan_scope_identity(scope)) == () for scope in scopes)
    assert all(not hierarchy.is_complete(pan_scope_identity(scope)) for scope in scopes)


def test_missing_parent_is_not_a_root_and_incompleteness_reaches_descendants():
    from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
    from fwmigrate.vendors.palo_alto.relationships.scopes import build_scope_hierarchy

    root = PANSourceScope(kind="device-group", name="root")
    broken = PANSourceScope(kind="device-group", name="broken", parent_device_group="absent")
    child = PANSourceScope(kind="device-group", name="child", parent_device_group="broken")
    hierarchy = build_scope_hierarchy([root, broken, child])

    assert hierarchy.is_complete(pan_scope_identity(root))
    assert not hierarchy.is_complete(pan_scope_identity(broken))
    assert not hierarchy.is_complete(pan_scope_identity(child))
    assert hierarchy.ancestors_of(pan_scope_identity(broken)) == ()
    assert hierarchy.ancestors_of(pan_scope_identity(child)) == ()


def test_reference_resolution_stays_ambiguous_when_parent_hierarchy_is_incomplete():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><devices>
      <entry name="panorama"><device-group><entry name="child">
        <parent-dg>missing-parent</parent-dg>
        <address><entry name="server"><ip-netmask>192.0.2.7/32</ip-netmask></entry></address>
        <devices><entry name="SER-A"><vsys><entry name="vsys1"><rulebase><security><rules>
          <entry name="allow"><source><member>server</member></source></entry>
        </rules></security></rulebase></entry></vsys></entry></devices>
      </entry></device-group></entry></devices></config>""")
    reference = next(item for item in analysis.relationships.reference_resolutions if item.owner_name == "allow")
    assert reference.status == "AMBIGUOUS"
    assert reference.reason_code == "INCOMPLETE_HIERARCHY"
