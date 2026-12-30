"""Tests for Preventive Maintenance (PM) Lookup analysis and Excel formula safety."""

from __future__ import annotations

from datetime import date
import io

from openpyxl import load_workbook

from fwmigrate.analysis.maintenance.checklist import (
    evaluate_fortigate_pm_checklist,
    evaluate_paloalto_pm_checklist,
)
from fwmigrate.source_reporting.pm_excel import export_pm_checklist_excel
from fwmigrate.vendors.fortigate.derived import build_derived_views as build_fg_derived
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.palo_alto.pipeline import build_derived_views as build_pa_derived
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from tests.support.analysis import FG_PM_PASS_CONF as _FG_PM_PASS_CONF
from tests.support.analysis import PA_PM_PASS_XML as _PA_PM_PASS_XML


_FG_PM_WARN_CONF = """#config-version=FGT60E-6.4.14-FW-build2093-230801:opmode=0:vdom=0:user=admin
config system global
    set hostname "FG-PM-WARN"
    set timezone 04
end
config system ntp
    set ntpsync disable
end
config system interface
    edit "wan1"
        set vdom "root"
        set ip 1.1.1.2 255.255.255.0
        set allowaccess http https ssh
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 1.1.1.1
        set device "wan1"
    next
end
"""


def test_fortigate_pm_checklist_all_15_checks_and_statuses():
    extracted = extract_fortigate_config(parse_fortigate_config(_FG_PM_PASS_CONF))
    derived = build_fg_derived(extracted.config, source_metadata=extracted.source_metadata)
    res = evaluate_fortigate_pm_checklist(
        extracted.config,
        derived,
        metadata=extracted.source_metadata,
        today=date(2026, 6, 1),
    )
    assert res["vendor"] == "fortigate"
    assert res["hostname"] == "FG-PM-EDGE"
    assert res["summary"]["total"] == 15
    by_no = {r["no"]: r for r in res["rows"]}
    assert set(by_no) == {
        "1.1", "1.4", "3.1", "3.2", "3.3", "4.1", "5.1",
        "6.2", "6.3", "6.5", "6.6", "6.7", "6.8", "6.9", "6.10",
    }
    assert by_no["6.5"]["status"] == "Pass"
    assert "time.cloudflare.com" in by_no["6.5"]["finding"]
    assert by_no["6.7"]["status"] == "Pass"
    assert "PROD-HA" in by_no["6.7"]["finding"]
    assert by_no["6.9"]["status"] == "Pass"
    assert "FortiAnalyzer 2 (10.10.0.50)" in by_no["6.9"]["finding"]
    assert "Syslog (10.10.0.51)" in by_no["6.9"]["finding"]
    assert by_no["4.1"]["status"] == "Warn"  # VPN configured, missing static route to hq-vpn

    warn_ext = extract_fortigate_config(parse_fortigate_config(_FG_PM_WARN_CONF))
    warn_res = evaluate_fortigate_pm_checklist(
        warn_ext.config,
        build_fg_derived(warn_ext.config, source_metadata=warn_ext.source_metadata),
        metadata=warn_ext.source_metadata,
        today=date(2026, 6, 1),
    )
    warn_by_no = {r["no"]: r for r in warn_res["rows"]}
    assert warn_by_no["3.1"]["status"] == "Fail"
    assert warn_by_no["6.2"]["status"] == "Fail"
    assert warn_by_no["6.3"]["status"] == "Fail"
    assert warn_by_no["6.5"]["status"] == "Warn"
    assert warn_by_no["6.7"]["status"] == "Info"
    assert warn_by_no["6.9"]["status"] == "Warn"


def test_paloalto_pm_checklist_all_10_checks_and_90_day_filter():
    pa_cfg = build_panos_config(_PA_PM_PASS_XML)
    res = evaluate_paloalto_pm_checklist(pa_cfg, build_pa_derived(pa_cfg), today=date(2026, 6, 1))
    assert res["vendor"] == "palo_alto"
    assert res["hostname"] == "PA-PM-PASS"
    assert res["summary"]["total"] == 10
    by_no = {r["no"]: r for r in res["rows"]}
    assert set(by_no) == {"1.1", "1.4", "4.2", "4.3", "4.4", "4.5", "4.6", "4.7", "4.8", "4.9"}
    assert by_no["4.2"]["status"] == "Pass"
    assert by_no["4.3"]["status"] == "Pass"
    assert by_no["4.5"]["status"] == "Pass"
    assert "10.0.0.2, 10.0.0.3" in by_no["4.5"]["finding"]
    assert by_no["4.7"]["status"] == "Pass"
    assert "Active-Active, Group 10, Peer 169.254.1.2, HA1 ha1-a" in by_no["4.7"]["finding"]
    assert by_no["4.8"]["status"] == "Pass"
    assert "2026/03/03 00:00:00" in by_no["4.8"]["guidance"]


def test_pm_checklist_excel_neutralizes_formula_prefixes():
    # Formula neutralization check on direct Excel builder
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
