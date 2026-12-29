from io import BytesIO
import json
from types import SimpleNamespace

from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.fmc.backup.lina_system import add_system_evidence
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.system_reporting import protocol_inspection_rows


def test_inspection_parameters_and_tcp_map_bindings_keep_hierarchy():
    config = map_deployment([], "1", "2")
    text = """policy-map type inspect dns DNS
 parameters
  message-length maximum client auto
  message-length maximum 512
  no tcp-inspection
  password secret
policy-map type inspect ip-options IP
 parameters
  eool action allow
  nop action clear
  router-alert action drop
tcp-map TCP
 tcp-options range 6 7 allow
 urgent-flag allow
 tcp-options range 250 2 allow
policy-map Global
 class Default
  set connection advanced-options TCP
service-policy Global global
"""
    add_system_evidence(config, text, "member")
    derived = build_ftd_derived_views(config)
    records = derived.policy_map_evidence
    assert records[18]["target_status"] == "OBSERVED"
    assert records[18]["target_line"] == 12
    assert 15 not in records
    rows = list(protocol_inspection_rows(config))
    client = next(row for row in rows if row["source_line"] == 3)
    assert (client["policy"], client["protocol"], client["variant"], client["value"]) == ("DNS", "dns", "client", "auto")
    tcp = next(row for row in rows if row["source_line"] == 13)
    assert (tcp["target"], tcp["parameter"], tcp["value"]) == ("TCP", "tcp-options range", "6-7 allow")
    assert "secret" not in json.dumps(config.source_metadata["lina_policy_map_rows"])
    output = BytesIO()
    export_ftd_excel(SimpleNamespace(config=config, derived=derived, validation=SimpleNamespace(issues=[])), output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        sheet = list(book["FMC Protocol Inspection"].iter_rows(values_only=True))
        header = sheet[2]
        assert "Parameter" in header and "Value" in header
        assert any(len(row) > header.index("Value") and row[header.index("Value")] == "6-7 allow"
                   for row in sheet[3:])
    finally:
        book.close()


def test_parameter_parser_rejects_wrong_context_and_invalid_values():
    config = map_deployment([], "1", "2")
    add_system_evidence(config, """policy-map type inspect http HTTP
 parameters
  message-length maximum 512
  eool action allow
policy-map type inspect dns DNS
 parameters
  message-length maximum 999999
tcp-map TCP
 tcp-options range 999 1000 allow
 urgent-flag secret
""", "member")
    assert not any(row["kind"] in {"inspect-parameter", "tcp-map-parameter"}
                   for row in config.source_metadata["lina_policy_map_rows"])
