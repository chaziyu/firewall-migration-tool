"""Regression tests for PAN-OS -> target vendor conversion bug fixes."""

from __future__ import annotations

from fwmigrate.conversion.palo_alto_to_fortigate.design.proposals import (
    build_target_proposals as fg_propose,
)
from fwmigrate.conversion.palo_alto_to_fortigate.options import FGMigrationOptions
from fwmigrate.conversion.palo_alto_to_fortigate.planner import PaloAltoToFortiGatePlanner
from fwmigrate.conversion.palo_alto_to_fortigate.rendering.renderer import FGCLIRenderer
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
