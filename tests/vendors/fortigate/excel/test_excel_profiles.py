from __future__ import annotations

from copy import deepcopy

import io

import unittest

from openpyxl import load_workbook
from openpyxl.utils import get_column_letter
import pytest

from fwmigrate.vendors.fortigate.derived import build_derived_views
from fwmigrate.vendors.fortigate.export import export_excel
from fwmigrate.vendors.fortigate.export.excel import _build_fast_workbook, _ExcelContext, _model_rows

from fwmigrate.vendors.fortigate.export.excel_schema import SHEET_ORDER
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.validation.validator import validate_config

from fwmigrate.source_reporting import ExcelExportProfile
from fwmigrate.source_reporting import ExcelExportMetrics
from tests.vendors.fortigate.excel.report_fixtures import ExcelReportFixture, _SAMPLE_CONFIG


class TestExcelProfiles(ExcelReportFixture, unittest.TestCase):
    def test_fast_excludes_traceability_appendices_and_keeps_full_intact(self):
        full = self._workbook(profile=ExcelExportProfile.FULL)
        fast = self._workbook(profile=ExcelExportProfile.FAST)

        assert {"FortiGate Source Inventory", "Extraction Coverage"} <= set(full.sheetnames)
        assert {"FortiGate Source Inventory", "Extraction Coverage"}.isdisjoint(fast.sheetnames)
        for workbook in (full, fast):
            assert {"SSL VPN Bookmark Owners", "SSL VPN Bookmarks"}.isdisjoint(workbook.sheetnames)
        assert "NTP Servers" not in fast.sheetnames
        assert {"Summary", "Review Required"} <= set(fast.sheetnames)

        summary = fast["Summary"]
        limitation = next(row[2] for row in summary if len(row) >= 3 and row[1].value == "Export Limitations")
        assert "FAST export omits command-level Source Inventory" in limitation.value
        links = [
            cell.hyperlink.target
            for row in summary.iter_rows()
            for cell in row
            if cell.hyperlink
        ]
        link_sheets = {target.split("'!")[0].lstrip("#'") for target in links}
        assert links
        assert link_sheets <= set(fast.sheetnames)
        assert {"FortiGate Source Inventory", "Extraction Coverage"}.isdisjoint(link_sheets)
        assert summary.sheet_view.showGridLines is True
        assert summary.sheet_view.zoomScale == 90
        for column, width in {"A": 30, "B": 36, "C": 54, "D": 16}.items():
            assert summary.column_dimensions[column].width == width
        assert limitation.alignment.wrap_text is True
        assert summary.row_dimensions[limitation.row].height >= 45
        assert all(cell.value != "Workbook navigation" for row in summary for cell in row)
        assert list(full["FortiGate Source Inventory"].iter_rows(min_row=3, values_only=True))
        assert list(full["Extraction Coverage"].iter_rows(min_row=3, values_only=True))

    def test_new_dns_ssl_dlp_and_automation_sheets_keep_summary_links_in_fast_and_full(self):
        source = '''config dnsfilter domain-filter
    edit 12
        set name deny-table
        config entries
            edit 7
                set domain "blocked.example.invalid"
                set type wildcard
                set action block
            next
        end
    next
end
config dnsfilter profile
    edit dns-profile
        config domain-filter
            set domain-filter-table 12
        end
    next
end
config firewall ssl-ssh-profile
    edit inspect
        config https
            set status deep-inspection
        end
        config ssl-exempt
            edit 9
                set type wildcard-fqdn
                set wildcard-fqdn "*.trusted.example"
            next
        end
    next
end
config dlp profile
    edit inspect-dlp
        config rule
            edit 3
                set action block
                set sensor sensor-a
            next
        end
    next
end
config dlp sensor
    edit sensor-a
        config entries
            edit 2
                set dictionary dict-a
            next
        end
    next
end
config system automation-trigger
    edit trigger-a
        set event-type reboot
    next
end
config system automation-action
    edit action-a
        set action-type script
        set script "inert evidence"
    next
end
config system automation-stitch
    edit stitch-a
        set status disable
        set trigger trigger-a
        config actions
            edit 8
                set action action-a
                set delay 10
            next
        end
    next
end
'''
        expected = {
            "DNS Domain Filter Tables", "DNS Domain Filter Entries", "SSL-SSH Protocol Settings",
            "SSL-SSH Exemptions", "DLP Profiles", "DLP Rules", "DLP Dependencies",
            "Automation Stitches", "Automation Triggers", "Automation Actions", "Automation Chain",
        }
        for profile in (ExcelExportProfile.FAST, ExcelExportProfile.FULL):
            workbook = self._workbook(source, profile)
            self.assertTrue(expected <= set(workbook.sheetnames))
            links = {cell.hyperlink.target for row in workbook["Summary"].iter_rows() for cell in row if cell.hyperlink}
            self.assertIn("#'DNS Domain Filter Tables'!A1", links)
            self.assertIn("#'Automation Stitches'!A1", links)
            if profile == ExcelExportProfile.FULL:
                profile_headers, profile_rows = self._rows(workbook["DNS Filter Profiles"])
                profile_row = next(row for row in profile_rows if row[profile_headers.index("Name")] == "dns-profile")
                self.assertEqual("deny-table", profile_row[profile_headers.index("Domain Filter Table Name")])
                self.assertEqual("Resolved", profile_row[profile_headers.index("Domain Filter Table Resolution")])
            headers, rows = self._rows(workbook["Automation Chain"])
            self.assertEqual(8, rows[0][headers.index("Action ID")])
            self.assertEqual(0, rows[0][headers.index("Order")])

    def test_fast_preserves_values_and_uses_low_style_table_writer(self):
        full = self._workbook(profile=ExcelExportProfile.FULL)
        fast = self._workbook(profile=ExcelExportProfile.FAST)

        common_sheets = (set(full.sheetnames) & set(fast.sheetnames)) - {"Summary", "Unsupported"}
        styled_sheets = {"Addresses", "Interfaces", "Policies", "NAT Rules", "Routes", "VPN Tunnels"}
        for sheet_name in common_sheets:
            full_rows = list(full[sheet_name].iter_rows(min_row=3, values_only=True))
            fast_rows = list(fast[sheet_name].iter_rows(min_row=3, values_only=True))
            if sheet_name == "Review Required":
                from tests.support.excel import comparable_review_rows

                full_rows = comparable_review_rows(full_rows, "FortiGate Source Inventory")
                fast_rows = comparable_review_rows(fast_rows, "Not included in FAST")
            assert full_rows == fast_rows, sheet_name
            if sheet_name not in styled_sheets:
                continue
            assert fast[sheet_name]["A1"].has_style
            assert fast[sheet_name].auto_filter.ref == full[sheet_name].auto_filter.ref
            assert not fast[sheet_name].merged_cells.ranges
        assert fast["Addresses"].column_dimensions["A"].width == 30

    def test_full_keeps_plain_scalars_and_wraps_long_business_values(self):
        workbook = self._workbook(_SAMPLE_CONFIG)
        sheet = workbook["Addresses"]

        assert sheet.sheet_view.showGridLines is True
        assert sheet["A1"].fill.fill_type == "solid"
        assert sheet["A1"].font.bold and sheet["A1"].font.color.rgb.endswith("FFFFFF")
        assert sheet["A3"].fill.fill_type == "solid"
        assert sheet["A3"].font.bold
        assert sheet["A3"].border.bottom.style == "thin"
        assert not sheet["A4"].has_style
        for cell in sheet[4]:
            if cell.has_style:
                assert cell.alignment.wrap_text and cell.alignment.vertical == "top"
        assert workbook["FortiGate Source Inventory"].sheet_view.showGridLines is True
        assert all(not cell.has_style for cell in workbook["FortiGate Source Inventory"][4])
        assert "Extraction Coverage" in workbook.sheetnames

    def test_full_column_widths_are_schema_based_and_hide_technical_columns(self):
        short = self._workbook('''config firewall address
    edit a
        set subnet 192.0.2.1 255.255.255.255
    next
end
''')
        long = self._workbook('''config firewall address
    edit "a very long address object name which should not resize columns"
        set subnet 192.0.2.1 255.255.255.255
        set comment "a very long description which should not resize columns"
    next
end
''')

        for sheet_name in ("Administrators", "Policies", "Addresses"):
            first, second = short[sheet_name], long[sheet_name]
            headers = [first.cell(3, col).value for col in range(1, first.max_column + 1)]
            assert [first.column_dimensions[get_column_letter(col)].width for col in range(1, first.max_column + 1)] == [
                second.column_dimensions[get_column_letter(col)].width for col in range(1, second.max_column + 1)
            ]
            if "Additional Settings" in headers:
                column = headers.index("Additional Settings") + 1
                assert first.column_dimensions[get_column_letter(column)].hidden is True

        assert short["Addresses"].column_dimensions["A"].width == 28
        policy_headers = [short["Policies"].cell(3, col).value for col in range(1, short["Policies"].max_column + 1)]
        for name in ("Source Interface", "Destination Interface"):
            column = policy_headers.index(name) + 1
            assert short["Policies"].column_dimensions[get_column_letter(column)].width == 32

    def test_fast_does_not_build_typed_source_inventory(self):
        import fwmigrate.vendors.fortigate.export.excel as fg_excel

        with pytest.MonkeyPatch.context() as monkeypatch:
            monkeypatch.setattr(
                fg_excel,
                "build_typed_source_inventory",
                lambda *args, **kwargs: self.fail("FAST must not build typed source inventory"),
            )
            extracted = extract_fortigate_config(parse_fortigate_config(_SAMPLE_CONFIG))
            derived = build_derived_views(extracted.config)
            validation = validate_config(extracted.config, derived=derived)
            export_excel(
                extracted=extracted,
                derived=derived,
                validation=validation,
                output=io.BytesIO(),
                source_name="sample.conf",
                profile=ExcelExportProfile.FAST,
            )

    def test_export_profiles_do_not_mutate_analysis(self):
        extracted = extract_fortigate_config(parse_fortigate_config(_SAMPLE_CONFIG))
        derived = build_derived_views(extracted.config)
        validation = validate_config(extracted.config, derived=derived)
        before = deepcopy((extracted.config, extracted.source_objects, derived, validation))

        for profile in (ExcelExportProfile.FAST, ExcelExportProfile.FULL):
            with self.subTest(profile=profile.value):
                export_excel(
                    extracted=extracted,
                    derived=derived,
                    validation=validation,
                    output=io.BytesIO(),
                    profile=profile,
                )
                assert (extracted.config, extracted.source_objects, derived, validation) == before

    def test_fast_export_metrics_are_value_free_and_split_build_from_save(self):
        extracted = extract_fortigate_config(parse_fortigate_config(_SAMPLE_CONFIG))
        derived = build_derived_views(extracted.config)
        validation = validate_config(extracted.config, derived=derived)
        without_metrics = io.BytesIO()
        with_metrics = io.BytesIO()
        export_kwargs = {
            "extracted": extracted,
            "derived": derived,
            "validation": validation,
            "profile": ExcelExportProfile.FAST,
            "source_name": "sample.conf",
        }
        export_excel(**export_kwargs, output=without_metrics)
        metrics = ExcelExportMetrics()
        export_excel(**export_kwargs, output=with_metrics, metrics=metrics)
        without_metrics.seek(0)
        with_metrics.seek(0)
        plain_book = load_workbook(without_metrics, data_only=False, read_only=True)
        measured_book = load_workbook(with_metrics, data_only=False, read_only=True)
        self.assertEqual(plain_book.sheetnames, measured_book.sheetnames)
        for sheet_name in plain_book.sheetnames:
            plain_values = list(plain_book[sheet_name].iter_rows(values_only=True))
            measured_values = list(measured_book[sheet_name].iter_rows(values_only=True))
            if sheet_name == "Summary":
                for rows in (plain_values, measured_values):
                    for index, row in enumerate(rows):
                        if "Generated UTC" in row:
                            values = list(row)
                            values[values.index("Generated UTC") + 1] = None
                            rows[index] = tuple(values)
            self.assertEqual(plain_values, measured_values, sheet_name)

        self.assertIn("workbook_build", metrics.stages)
        self.assertIn("workbook_save", metrics.stages)
        self.assertIn("excel_context", metrics.stages)
        self.assertIn("fast_summary", metrics.stages)
        self.assertIn("other_sheet_total", metrics.stages)
        self.assertIn("excel_total", metrics.stages)
        by_name = {sheet["sheet_name"]: sheet for sheet in metrics.sheets}
        for name in ("Addresses", "Policies", "Interfaces", "NAT Rules", "Routes", "VPN Tunnels"):
            self.assertIn(name, by_name)
            self.assertEqual(
                set(by_name[name]),
                {"sheet_name", "row_count", "column_count", "duration_ms"},
            )
        diagnostics = repr(metrics.as_dict())
        for source_value in ("FG-TEST", "wan-dhcp", "source-user", "do-not-export-this-secret"):
            self.assertNotIn(source_value, diagnostics)

    def test_fast_sheet_timing_starts_before_first_row_is_materialized(self):
        import fwmigrate.vendors.fortigate.export.excel as fg_excel

        extracted = extract_fortigate_config(parse_fortigate_config(_SAMPLE_CONFIG))
        derived = build_derived_views(extracted.config)
        validation = validate_config(extracted.config, derived=derived)
        context = _ExcelContext(
            extracted=extracted,
            derived=derived,
            validation=validation,
            profile=ExcelExportProfile.FAST,
            source_name="sample.conf",
        )
        events = []
        times = iter((1.0, 2.0, 0.0, 0.1))

        def timed_counter():
            events.append("perf")
            return next(times)

        def rows_for_sheet(sheet_name, _context, _headers):
            assert sheet_name == "Addresses"

            def rows():
                events.append("first_row")
                yield {"Name": "timed"}

            return rows()

        metrics = ExcelExportMetrics()
        with pytest.MonkeyPatch.context() as monkeypatch:
            monkeypatch.setattr(fg_excel, "SHEET_ORDER", ("Summary", "Addresses"))
            monkeypatch.setattr(fg_excel, "perf_counter", timed_counter)
            monkeypatch.setattr(fg_excel, "_rows_for_sheet", rows_for_sheet)
            workbook = _build_fast_workbook(context, metrics=metrics)

        workbook.save(io.BytesIO())
        self.assertEqual(["perf", "first_row", "perf"], events[:3])
        by_name = {sheet["sheet_name"]: sheet for sheet in metrics.sheets}
        self.assertEqual(1000.0, by_name["Addresses"]["duration_ms"])

    def test_model_rows_precompute_sheet_mapping_once(self):
        extracted = extract_fortigate_config(parse_fortigate_config(_SAMPLE_CONFIG))
        derived = build_derived_views(extracted.config)
        validation = validate_config(extracted.config, derived=derived)
        context = _ExcelContext(
            extracted=extracted,
            derived=derived,
            validation=validation,
            profile=ExcelExportProfile.FAST,
            source_name="sample.conf",
        )

        class CountingMapping(dict):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.items_calls = 0

            def items(self):
                self.items_calls += 1
                return super().items()

        mapping = CountingMapping({"Name": "name", "VDOM": "vdom"})
        headers = ("Name", "VDOM", "Analysis Status", "Review Reasons", "Additional Settings")
        rows = list(
            _model_rows(
                context,
                extracted.config.interfaces[:2],
                headers,
                mapping,
                domains=("interface",),
            )
        )

        self.assertEqual(2, len(rows))
        self.assertEqual(1, mapping.items_calls)

    def test_summary_uses_explicit_fortios_version_header(self):
        workbook = self._workbook(
            "#config-version=FG100E-7.2.13-FW-build1762-260128:opmode=0:vdom=0\n"
        )
        summary = workbook["Summary"]
        summary_values = {
            row[1]: row[2] for row in summary.iter_rows(values_only=True) if len(row) >= 3 and row[1]
        }
        self.assertEqual("7.2.13", summary_values["FortiOS Version"])

        workbook = self._workbook("# no config version\n")
        no_ver_values = {
            row[1]: row[2] for row in workbook["Summary"].iter_rows(values_only=True) if len(row) >= 3 and row[1]
        }
        self.assertEqual("Not reported", no_ver_values["FortiOS Version"])
