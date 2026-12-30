"""Fail-closed analysis checks for ambiguous data, scope and sensitive output."""

import io
from types import SimpleNamespace

import pytest
from openpyxl import load_workbook

from fwmigrate.analysis.configuration.diff import diff_fortigate_configs, diff_paloalto_configs
from fwmigrate.analysis.objects.ip_match import parse_where_used_query, query_matches_ip_text
from fwmigrate.analysis.objects.semantics import AddressKind, DefinitionStatus
from fwmigrate.source_reporting.pm_excel import export_pm_checklist_excel
from fwmigrate.source_reporting.policy_relationships import _fg_resolve
from fwmigrate.vendors.cisco_ftd.model.source import CiscoFTDConfig
from fwmigrate.vendors.cisco_ftd.security_audit import build_ftd_overview
from fwmigrate.vendors.fortigate.address_semantics import classify_address as classify_fortigate
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind, build_reference_index
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.firewall.security_rule import PANSecurityRule
from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress, PANAddressGroup
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.transform.objects.address import classify_address as classify_panos
from fwmigrate.vendors.palo_alto.where_used import search_paloalto_where_used


_FG_BASE = """#config-version=FGT60F-7.4.9-FW-build2829-250101:opmode=0:vdom=0:user=admin
config system interface
    edit "internal"
        set vdom "root"
        set ip 10.10.0.1 255.255.255.0
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 1.1.1.1
        set device "internal"
    next
end
config firewall vip
    edit "VIP_1"
        set extip 2.2.2.2
        set mappedip "10.10.0.50"
    next
end
config vpn ipsec phase1-interface
    edit "VPN_A"
        set interface "internal"
        set ike-version 2
        set proposal aes256-sha256
        set dhgrp 14
        set remote-gw 9.9.9.9
        set psksecret ENC SUPER_SECRET_DO_NOT_LEAK
    next
end
config firewall policy
    edit 1
        set name "Allow_Web"
        set srcintf "internal"
        set dstintf "internal"
        set srcaddr "all"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
    next
    edit 2
        set name "Old_Rule"
        set srcintf "internal"
        set dstintf "internal"
        set srcaddr "all"
        set dstaddr "all"
        set service "HTTP"
        set action deny
    next
end
"""

_FG_CHANGED = """#config-version=FGT60F-7.4.9-FW-build2829-250101:opmode=0:vdom=0:user=admin
config system interface
    edit "internal"
        set vdom "root"
        set ip 10.10.0.1 255.255.255.0
        set allowaccess https
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 1.1.1.2
        set device "internal"
    next
end
config firewall vip
    edit "VIP_1"
        set extip 2.2.2.2
        set mappedip "10.10.0.50"
    next
end
config vpn ipsec phase1-interface
    edit "VPN_A"
        set interface "internal"
        set ike-version 2
        set proposal aes256-sha256
        set dhgrp 14
        set remote-gw 9.9.9.10
        set psksecret ENC NEW_SECRET_DO_NOT_LEAK
    next
end
config firewall policy
    edit 1
        set name "Allow_Web"
        set srcintf "internal"
        set dstintf "internal"
        set srcaddr "all"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
    next
    edit 3
        set name "New_Rule"
        set srcintf "internal"
        set dstintf "internal"
        set srcaddr "all"
        set dstaddr "all"
        set service "SSH"
        set action accept
    next
end
"""

_PA_BASE = """<config version="11.1.0">
  <devices><entry name="fw">
    <network>
      <interface><ethernet><entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry></ethernet></interface>
      <virtual-router><entry name="default"><routing-table><ip><static-route><entry name="def"><destination>0.0.0.0/0</destination><interface>ethernet1/1</interface><nexthop><ip-address>10.0.0.254</ip-address></nexthop></entry></static-route></ip></routing-table></entry></virtual-router>
      <ike><gateway><entry name="GW1"><local-address><interface>ethernet1/1</interface></local-address><peer-address><ip>8.8.4.4</ip></peer-address><authentication><pre-shared-key><key>PA_SECRET_1</key></pre-shared-key></authentication></entry></gateway></ike>
      <tunnel><ipsec><entry name="TUN1"><auto-key><ike-gateway><entry name="GW1"/></ike-gateway></auto-key><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec></tunnel>
    </network>
    <vsys><entry name="vsys1"><rulebase>
      <security><rules><entry name="R1"><from><member>trust</member></from><to><member>untrust</member></to><action>allow</action></entry></rules></security>
    </rulebase></entry></vsys>
  </entry></devices>
</config>"""

_PA_CHANGED = """<config version="11.1.0">
  <devices><entry name="fw">
    <network>
      <interface><ethernet><entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.2/24"/></ip></layer3></entry></ethernet></interface>
      <virtual-router><entry name="default"><routing-table><ip><static-route><entry name="def"><destination>0.0.0.0/0</destination><interface>ethernet1/1</interface><nexthop><ip-address>10.0.0.253</ip-address></nexthop></entry></static-route></ip></routing-table></entry></virtual-router>
      <ike><gateway><entry name="GW1"><local-address><interface>ethernet1/1</interface></local-address><peer-address><ip>8.8.8.8</ip></peer-address><authentication><pre-shared-key><key>PA_SECRET_2</key></pre-shared-key></authentication></entry></gateway></ike>
      <tunnel><ipsec><entry name="TUN1"><auto-key><ike-gateway><entry name="GW1"/></ike-gateway></auto-key><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec></tunnel>
    </network>
    <vsys><entry name="vsys1"><rulebase>
      <security><rules>
        <entry name="R1"><from><member>trust</member></from><to><member>untrust</member></to><action>deny</action></entry>
        <entry name="R2"><from><member>trust</member></from><to><member>dmz</member></to><action>allow</action></entry>
      </rules></security>
    </rulebase></entry></vsys>
  </entry></devices>
</config>"""


@pytest.mark.parametrize("vendor", ["fortigate", "palo_alto"])
def test_config_diff_runtime_and_redaction(vendor):
    if vendor == "fortigate":
        before = extract_fortigate_config(parse_fortigate_config(_FG_BASE)).config
        after = extract_fortigate_config(parse_fortigate_config(_FG_CHANGED)).config
        compare = diff_fortigate_configs
        secrets = ("SUPER_SECRET_DO_NOT_LEAK", "NEW_SECRET_DO_NOT_LEAK")
    else:
        before = build_panos_config(_PA_BASE)
        after = build_panos_config(_PA_CHANGED)
        compare = diff_paloalto_configs
        secrets = ("PA_SECRET_1", "PA_SECRET_2")

    assert compare(before, before)["has_diff"] is False
    result = compare(before, after)
    assert result["has_diff"] is True
    assert result["summary"]["total"] > 0
    assert all(secret not in str(result) for secret in secrets)
    assert compare(before, before)["has_diff"] is False


def test_empty_scope_does_not_inherit_root_interface():
    config = FortiGateConfig(network={"interfaces": [FGInterface(name="wan1", vdom="root")]})
    index = build_reference_index(config)
    kinds = (ReferenceKind.INTERFACE,)
    assert _fg_resolve(index, SimpleNamespace(vdom="root"), "wan1", kinds)[0] == "resolved"
    assert _fg_resolve(index, SimpleNamespace(vdom=""), "wan1", kinds)[1] is None
    assert _fg_resolve(index, SimpleNamespace(vdom=None), "wan1", kinds)[0] == "unverified"


def test_palo_alto_where_used_with_shared_and_vsys_scope() -> None:
    from fwmigrate.vendors.palo_alto.model.firewall.config import PANFirewallConfig
    from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
    shared_scope = PANSourceScope(kind="shared", name="shared")
    vsys1 = PANSourceScope(kind="vsys", name="vsys1")
    vsys2 = PANSourceScope(kind="vsys", name="vsys2")
    cfg = PANOSConfig(
        objects=PANObjectConfig(
            addresses=[
                PANAddress(name="shared-srv", scope=shared_scope, ip_netmask="10.50.0.10/32", source_path="shared/address"),
                PANAddress(name="vsys2-srv", scope=vsys2, ip_netmask="10.50.0.20/32", source_path="vsys2/address"),
            ],
            address_groups=[
                PANAddressGroup(name="grp-v1", scope=vsys1, static_members=["shared-srv"], source_path="vsys1/address-group"),
                PANAddressGroup(name="grp-v2", scope=vsys2, static_members=["vsys2-srv"], source_path="vsys2/address-group"),
            ],
        ),
        firewall=PANFirewallConfig(
            security_rules=[
                PANSecurityRule(name="allow-v1", scope=vsys1, source=["grp-v1"], destination=["any"], source_path="vsys1/security"),
                PANSecurityRule(name="allow-v2", scope=vsys2, source=["grp-v2"], destination=["any"], source_path="vsys2/security"),
            ],
        ),
    )

    res = search_paloalto_where_used(cfg, "10.50.0.10")
    policy_cat = next(c for c in res["categories"] if c["key"] == "policies")
    assert [p["name"] for p in policy_cat["rows"]] == ["allow-v1"]


def test_ambiguous_addresses_fail_closed():
    for item, version in (
        (FGAddress(name="explicit-missing-type", explicit_fields={"type"}), None),
        (FGAddress(name="future", raw_extra={"future-selector": "x"}), None),
        (FGAddress(name="dynamic", sub_type="ems-tag"), None),
        (FGAddress(name="conflict", subnet="192.0.2.1/32", fqdn="host.example.test"), None),
        (FGAddress(name="reported", type="ipmask", explicit_fields={"subnet"}), None),
        (FGAddress(name="v6", address_family="ipv6"), None),
        (FGAddress(name="fqdn", fqdn="example.test"), "7.6.1"),
        (FGAddress(name="future", raw_extra={"future-selector": "x"}), "7.6.1"),
        (FGAddress(name="invalid", type="ipmask", subnet="bad"), "7.6.1"),
        (FGAddress(name="reported", type="ipmask", explicit_fields={"subnet"}), "7.6.1"),
    ):
        assert classify_fortigate(item, fortios_version=version).normalized_value != "0.0.0.0/0"

    conflict = classify_panos(PANAddress(name="bad", source_path="/shared/address/entry",
                                          ip_netmask="192.0.2.0/24", fqdn="host.example.test"))
    assert conflict.address_kind is AddressKind.UNKNOWN
    assert conflict.definition_status is DefinitionStatus.AMBIGUOUS
    assert query_matches_ip_text(parse_where_used_query("192.0.2.10"), "2001:db8::/32") is None
    assert query_matches_ip_text(parse_where_used_query("2001:db8::1"), "192.0.2.0/24") is None
    assert parse_where_used_query("2001:db8::10-2001:db8::1").mode == "name"


def test_missing_and_conflicting_management_evidence():
    config = CiscoFTDConfig.model_validate({
        "interfaces": [{"name": "eth1", "nameif": "outside", "ip": "8.8.8.8"}],
        "management_settings": [
            {"name": "http", "setting": "http access", "values": ["0.0.0.0", "0.0.0.0", "outside"]},
        ],
    })
    assert build_ftd_overview(config)["exposure_coverage"] == "unavailable"
    assert build_ftd_overview(config)["exposure"] == []
    assert build_ftd_overview(CiscoFTDConfig())["posture"]["disk"] == "Not reported"


def test_pm_checklist_excel_neutralizes_formula_prefixes():
    formula_bytes = export_pm_checklist_excel(
        {
            "vendor": "fortigate",
            "vendor_label": "FortiGate",
            "hostname": "=CMD|calc",
            "subtitle": "sub",
            "summary": {"pass": 1, "warn": 0, "fail": 0, "info": 0, "total": 1},
            "rows": [
                {
                    "no": "1.1",
                    "category": "Cat",
                    "task": "+Task",
                    "status": "Pass",
                    "finding": "@finding",
                    "guidance": "-guide",
                }
            ],
        }
    )
    f_wb = load_workbook(io.BytesIO(formula_bytes))
    f_ws = f_wb["PM Lookup"]
    assert str(f_ws["B2"].value).startswith("'")
    assert str(f_ws["C6"].value).startswith("'")
    assert str(f_ws["E6"].value).startswith("'")
    assert str(f_ws["F6"].value).startswith("'")
    assert all(cell.data_type != "f" for row in f_ws for cell in row)
    f_wb.close()
