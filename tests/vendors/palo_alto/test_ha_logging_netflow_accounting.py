from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.source_accounting import build_source_accounting
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.web_report import build_panos_preview


SOURCE = """<config><shared><server-profile><netflow><entry name='flow'>
<server><entry name='collector'><host>192.0.2.3</host></entry></server></entry></netflow></server-profile>
<log-settings><syslog><entry name='log'><server><entry name='server'><port>514</port></entry></server></entry></syslog>
<snmptrap><entry name='trap'><version><v3><server><entry name='server'><authpwd>do-not-leak</authpwd><manager>192.0.2.4</manager></entry></server></v3></version></entry></snmptrap>
<system><match-list><entry name='match'><filter>all</filter></entry></match-list></system></log-settings></shared>
<devices><entry name='fw'><network><interface><ethernet><entry name='ethernet1/1'><layer3>
<netflow-profile>flow</netflow-profile><ip><entry name='192.0.2.1/24'/></ip>
<units><entry name='ethernet1/1.1'><netflow-profile>missing</netflow-profile></entry></units>
</layer3></entry></ethernet></interface></network><deviceconfig><high-availability><group><monitoring>
<link-monitoring><link-group><entry name='same'><interface><member>ethernet1/1</member></interface></entry><entry name='same'><future>retain</future></entry></link-group></link-monitoring>
<path-monitoring><path-group><virtual-router><entry name='vr'><destination-ip-group><entry name='dest'><enabled>yes</enabled></entry></destination-ip-group></entry></virtual-router></path-group></path-monitoring>
</monitoring></group></high-availability></deviceconfig></entry></devices></config>"""


def test_nested_accounting_and_reports_preserve_occurrence_and_secrets():
    analysis = PaloAltoSourceReporter().analyze_source(SOURCE)
    coverage = {row.domain: row for row in analysis.accounting.coverage}
    domains = ("ha_link_monitor_group", "ha_path_monitor_virtual_router", "ha_path_monitor_destination_group",
               "syslog_server", "snmptrap_server", "netflow_server", "log_category_match_list", "interface_ipv4_address")
    for domain in domains:
        row = coverage[domain]
        assert row.status == "EXTRACTED" and row.typed_objects == row.source_records > 0
    assert coverage["ha_link_monitor_group"].source_records == 2
    refs = {ref.owner_name: ref for ref in analysis.derived.reference_resolutions if ref.owner_field == "netflow_profile"}
    assert refs["ethernet1/1"].status == "RESOLVED"
    assert refs["ethernet1/1.1"].status == "UNRESOLVED"
    preview = build_panos_preview(analysis)
    assert "do-not-leak" not in str(preview)
    preview_coverage = {row["domain"]: row for row in preview["extraction_coverage"]}
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    book = load_workbook(BytesIO(output.getvalue()), read_only=True, data_only=True)
    rows = list(book["Extraction Coverage"].values)
    header = next(row for row in rows if "Source Domain" in row)
    excel_coverage = {row[header.index("Source Domain")]: dict(zip(header, row)) for row in rows[rows.index(header) + 1:] if row[header.index("Source Domain")]}
    for domain in domains:
        assert preview_coverage[domain]["typed_objects"] == excel_coverage[domain]["Typed Objects"] == coverage[domain].typed_objects
    rows = list(book["Interfaces"].values)
    header = next(row for row in rows if "NetFlow Profile" in row)
    assert any(len(row) > header.index("NetFlow Profile") and row[header.index("NetFlow Profile")] == "flow" for row in rows)
    assert "do-not-leak" not in str(list(book["SNMP Trap Profiles"].values))
    analysis.config.ha_configs[0].group["monitoring"]["link-monitoring"]["link-group"]["entry"].pop()
    accounting = build_source_accounting(analysis.config, analysis.derived)
    records = [row for row in analysis.config.source_inventory if row.source_path.endswith("link-group/entry")]
    assert [accounting.inventory_status(row) for row in records] == ["EXTRACTED", "SOURCE_ONLY"]
