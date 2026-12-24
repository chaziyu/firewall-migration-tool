from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.web_report import build_panos_preview


def test_interface_settings_survive_extraction_and_reports():
    source = """<config><devices><entry name='fw'><network><interface><ethernet>
      <entry name='ethernet1/1'><layer3><ndp-proxy><enabled>no</enabled></ndp-proxy>
        <lldp><enable>yes</enable></lldp><netflow-profile>flow</netflow-profile>
        <sdwan-link-settings><enable>yes</enable><ipv6-enable>no</ipv6-enable>
          <upstream-nat><static-ip>192.0.2.20</static-ip><enable>yes</enable><future>keep</future></upstream-nat>
        </sdwan-link-settings><units><entry name='ethernet1/1.10'>
          <ndp-proxy><enabled>yes</enabled></ndp-proxy><lldp><enable>no</enable></lldp>
          <sdwan-link-settings><upstream-nat><enable>no</enable><static-ip/></upstream-nat></sdwan-link-settings>
        </entry></units></layer3></entry><entry name='ethernet1/2'><layer3/></entry>
    </ethernet></interface></network></entry></devices></config>"""
    analysis = PaloAltoSourceReporter().analyze_source(source)
    physical, absent = analysis.config.interfaces
    unit = analysis.config.interface_units[0]
    assert (physical.ndp_proxy_enabled, physical.lldp_enable, physical.upstream_nat, physical.upstream_nat_static_ip) == ("no", "yes", "yes", "192.0.2.20")
    assert (unit.ndp_proxy_enabled, unit.lldp_enable, unit.upstream_nat, unit.upstream_nat_static_ip) == ("yes", "no", "no", "")
    assert absent.ndp_proxy_enabled is None and absent.lldp_enable is None and absent.upstream_nat_static_ip is None
    assert "upstream_nat_static_ip" in unit.explicit_fields
    assert physical.raw_extra["layer3"]["sdwan-link-settings"]["upstream-nat"]["future"] == "keep"
    preview = build_panos_preview(analysis)
    rows = preview["sections"]["interface_topology"]
    row = next(row for row in rows if row["name"] == "ethernet1/1")
    assert (row["ndp_proxy_enabled"], row["lldp_enable"], row["upstream_nat_static_ip"]) == ("no", "yes", "192.0.2.20")
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    book = load_workbook(BytesIO(output.getvalue()), read_only=True, data_only=True)
    rows = list(book["Interfaces"].values)
    header = next(row for row in rows if "NDP Proxy Enabled" in row)
    row = next(row for row in rows if "ethernet1/1" in row and len(row) > header.index("NDP Proxy Enabled"))
    assert [row[header.index(column)] for column in ("NDP Proxy Enabled", "LLDP Enabled", "Upstream NAT Static IP")] == ["no", "yes", "192.0.2.20"]


def test_conflicting_or_ambiguous_lldp_is_retained_without_guessing():
    source = """<config><devices><entry name='fw'><network><interface><ethernet>
      <entry name='ethernet1/1'><lldp><enable>yes</enable></lldp><layer3><lldp><enable>no</enable></lldp></layer3></entry>
      <entry name='ethernet1/2'><layer3><ndp-proxy><enabled>yes</enabled><enabled>no</enabled></ndp-proxy></layer3></entry>
    </ethernet></interface></network></entry></devices></config>"""
    conflict, ambiguous = PaloAltoSourceReporter().analyze_source(source).config.interfaces
    assert conflict.lldp_enable is None
    assert "lldp" in conflict.raw_extra and "lldp" in conflict.raw_extra["layer3"]
    assert ambiguous.ndp_proxy_enabled is None and "ndp-proxy" in ambiguous.raw_extra["layer3"]
