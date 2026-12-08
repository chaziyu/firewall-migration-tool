"""Regression tests for PAN-OS -> target vendor conversion bug fixes."""

from __future__ import annotations

import json

from fwmigrate.conversion.palo_alto_to_checkpoint.options import CPMigrationOptions
from fwmigrate.conversion.palo_alto_to_checkpoint.planner import PaloAltoToCheckPointPlanner
from fwmigrate.conversion.palo_alto_to_checkpoint.rendering.management import CPManagementRenderer
from fwmigrate.conversion.palo_alto_to_cisco_asa.options import ASAMigrationOptions
from fwmigrate.conversion.palo_alto_to_cisco_asa.planner import PaloAltoToCiscoASAPlanner
from fwmigrate.conversion.palo_alto_to_cisco_asa.rendering.renderer import ASACLIRenderer
from fwmigrate.conversion.palo_alto_to_cisco_ftd.options import FTDMigrationOptions
from fwmigrate.conversion.palo_alto_to_cisco_ftd.planner import PaloAltoToCiscoFTDPlanner
from fwmigrate.conversion.palo_alto_to_cisco_ftd.rendering.fmc import FMCRequestRenderer
from fwmigrate.conversion.palo_alto_to_fortigate.design.proposals import (
    build_target_proposals as fg_propose,
)
from fwmigrate.conversion.palo_alto_to_fortigate.options import FGMigrationOptions
from fwmigrate.conversion.palo_alto_to_fortigate.planner import PaloAltoToFortiGatePlanner
from fwmigrate.conversion.palo_alto_to_fortigate.rendering.renderer import FGCLIRenderer
from fwmigrate.conversion.palo_alto_to_juniper_srx.options import SRXMigrationOptions
from fwmigrate.conversion.palo_alto_to_juniper_srx.planner import PaloAltoToJuniperSRXPlanner
from fwmigrate.conversion.palo_alto_to_juniper_srx.rendering.renderer import JunosSetRenderer
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters


def _analyze_pan(xml: str):
    register_builtin_source_reporters()
    return source_reporters.get("palo_alto").analyze_source(xml)


def test_fortigate_sanitizes_multiline_comments_without_mutating_source():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="localhost.localdomain">
      <network>
        <interface>
          <ethernet>
            <entry name="ethernet1/1">
              <layer3><ip><entry name="10.0.0.1/24"/></ip></layer3>
            </entry>
            <entry name="ethernet1/2">
              <layer3><ip><entry name="10.0.1.1/24"/></ip></layer3>
            </entry>
          </ethernet>
        </interface>
      </network>
      <vsys>
        <entry name="vsys1">
          <zone>
            <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
            <entry name="untrust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
          </zone>
          <address>
            <entry name="app_srv">
              <ip-netmask>10.0.0.10/32</ip-netmask>
              <description>Line one&#13;
Line two</description>
            </entry>
            <entry name="blank_desc_srv">
              <ip-netmask>10.0.0.11/32</ip-netmask>
              <description>&#10;   &#9;</description>
            </entry>
          </address>
          <rulebase>
            <security>
              <rules>
                <entry name="allow_app">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>app_srv</member></source>
                  <destination><member>any</member></destination>
                  <application><member>any</member></application>
                  <service><member>any</member></service>
                  <action>allow</action>
                  <negate-source>no</negate-source>
                  <negate-destination>no</negate-destination>
                  <disabled>no</disabled>
                  <description>Rule line 1&#10;Rule line 2</description>
                </entry>
              </rules>
            </security>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
"""
    analysis = _analyze_pan(xml)
    orig_addr_desc = analysis.config.addresses[0].description
    assert "\n" in orig_addr_desc

    opts = fg_propose(analysis.config, analysis.derived, FGMigrationOptions())[0]
    plan = PaloAltoToFortiGatePlanner().plan(analysis.config, analysis.derived, opts)
    rendered = FGCLIRenderer().render(plan, opts)

    assert analysis.config.addresses[0].description == orig_addr_desc
    addr_item = next(i for i in plan.items if i.family == "address" and i.source_name == "app_srv")
    assert dict(addr_item.settings)["comment"] == ("Line one Line two",)
    blank_item = next(i for i in plan.items if i.family == "address" and i.source_name == "blank_desc_srv")
    assert "comment" not in dict(blank_item.settings)
    pol_item = next(i for i in plan.items if i.family == "policy" and i.source_name == "allow_app")
    assert dict(pol_item.settings)["comments"] == ("Rule line 1 Rule line 2",)
    assert "Line one Line two" in rendered.text


def test_checkpoint_and_ftd_handle_virtual_router_without_static_routes():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="localhost.localdomain">
      <network>
        <virtual-router>
          <entry name="default"/>
        </virtual-router>
      </network>
      <vsys>
        <entry name="vsys1">
          <address>
            <entry name="host_1">
              <ip-netmask>192.0.2.10/32</ip-netmask>
            </entry>
          </address>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
"""
    analysis = _analyze_pan(xml)
    assert analysis.config.virtual_routers[0].static_routes is None

    cp_opts = CPMigrationOptions(
        source_scope="vsys:vsys1:device:localhost.localdomain",
        management_api_version="1.8.1",
        policy_package="PA_Migration_Pkg",
        target_mode="new",
    )
    cp_plan = PaloAltoToCheckPointPlanner().plan(analysis.config, analysis.derived, cp_opts)
    cp_rendered = CPManagementRenderer().render(cp_plan)
    assert cp_rendered.operation_count >= 1

    ftd_opts = FTDMigrationOptions(
        source_scope="vsys:vsys1:device:localhost.localdomain",
        manager_target="192.0.2.10",
        domain_id="e276abec-e0f2-11e3-8169-6d9ed49b625f",
        policy_name="PA_Migration_ACP",
        target_mode="new",
    )
    ftd_plan = PaloAltoToCiscoFTDPlanner().plan(analysis.config, analysis.derived, ftd_opts)
    ftd_rendered = FMCRequestRenderer().render(ftd_plan)
    assert ftd_rendered.operation_count >= 1


def test_services_with_omitted_source_port_and_inactive_override_convert_while_active_override_blocks():
    xml = """\
<config version="11.1.0">
  <devices>
    <entry name="localhost.localdomain">
      <vsys>
        <entry name="vsys1">
          <service>
            <entry name="svc_no_src">
              <protocol><tcp><port>8443</port></tcp></protocol>
            </entry>
            <entry name="svc_inactive_override">
              <protocol><udp><port>5353</port><override><no/></override></udp></protocol>
            </entry>
            <entry name="svc_active_override">
              <protocol><tcp><port>443</port><override><yes><timeout>30</timeout></yes></override></tcp></protocol>
            </entry>
          </service>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
"""
    analysis = _analyze_pan(xml)
    scope = "vsys:vsys1:device:localhost.localdomain"

    # 1. Juniper SRX
    srx_plan = PaloAltoToJuniperSRXPlanner().plan(
        analysis.config, analysis.derived, SRXMigrationOptions(source_scope=scope)
    )
    srx_rendered = JunosSetRenderer().render(srx_plan)
    srx_by_name = {i.source_name: i for i in srx_plan.items if i.family == "service"}
    assert not srx_by_name["svc_no_src"].blockers
    assert not srx_by_name["svc_inactive_override"].blockers
    assert "SERVICE_OVERRIDE_OR_UNKNOWN_SETTINGS_UNSUPPORTED" in srx_by_name["svc_active_override"].blockers
    assert "set applications application svc_inactive_override protocol udp" in srx_rendered.command_text

    # 2. Cisco ASA
    asa_plan = PaloAltoToCiscoASAPlanner().plan(
        analysis.config,
        analysis.derived,
        ASAMigrationOptions(source_scope=scope, new_target_confirmed=True, routing_complete=True),
    )
    asa_rendered = ASACLIRenderer().render(asa_plan)
    asa_by_name = {i.source_name: i for i in asa_plan.items if i.family == "service"}
    assert not asa_by_name["svc_no_src"].blockers
    assert not asa_by_name["svc_inactive_override"].blockers
    assert "SERVICE_OVERRIDE_OR_UNKNOWN_SETTINGS_UNSUPPORTED" in asa_by_name["svc_active_override"].blockers
    assert "service-object tcp destination eq 8443" in asa_rendered.command_text
    assert "service-object udp destination eq 5353" in asa_rendered.command_text

    # 3. Check Point
    cp_plan = PaloAltoToCheckPointPlanner().plan(
        analysis.config,
        analysis.derived,
        CPMigrationOptions(
            source_scope=scope,
            management_api_version="1.8.1",
            policy_package="PA_Migration_Pkg",
            target_mode="new",
        ),
    )
    cp_rendered = CPManagementRenderer().render(cp_plan)
    cp_ops = json.loads(cp_rendered.files["checkpoint_management_operations.json"])["operations"]
    cp_groups = {i.source_name: i for i in cp_plan.items if i.family == "service_group"}
    assert not cp_groups["svc_no_src"].blockers
    assert not cp_groups["svc_inactive_override"].blockers
    assert "SERVICE_OVERRIDE_OR_UNKNOWN_SETTINGS_UNSUPPORTED" in cp_groups["svc_active_override"].blockers
    tcp_leaf_ops = [op for op in cp_ops if op["path"] == "/web_api/add-service-tcp"]
    udp_leaf_ops = [op for op in cp_ops if op["path"] == "/web_api/add-service-udp"]
    assert len(tcp_leaf_ops) == 1
    assert tcp_leaf_ops[0]["request_body_template"]["port"] == "8443"
    assert "source-port" not in tcp_leaf_ops[0]["request_body_template"]
    assert len(udp_leaf_ops) == 1
    assert udp_leaf_ops[0]["request_body_template"]["port"] == "5353"
    assert "source-port" not in udp_leaf_ops[0]["request_body_template"]

    # 4. Cisco FTD
    ftd_plan = PaloAltoToCiscoFTDPlanner().plan(
        analysis.config,
        analysis.derived,
        FTDMigrationOptions(
            source_scope=scope,
            manager_target="192.0.2.10",
            domain_id="e276abec-e0f2-11e3-8169-6d9ed49b625f",
            policy_name="PA_Migration_ACP",
            target_mode="new",
        ),
    )
    ftd_rendered = FMCRequestRenderer().render(ftd_plan)
    ftd_by_name = {i.source_name: i for i in ftd_plan.items if i.family == "service"}
    assert not ftd_by_name["svc_no_src"].blockers
    assert not ftd_by_name["svc_inactive_override"].blockers
    assert "SERVICE_OVERRIDE_OR_UNKNOWN_SETTINGS_UNSUPPORTED" in ftd_by_name["svc_active_override"].blockers
    assert ftd_rendered.operation_count >= 2
