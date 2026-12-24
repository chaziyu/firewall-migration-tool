from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from enum import Enum
import io
from types import SimpleNamespace
import unittest

from openpyxl import load_workbook
from openpyxl.utils import get_column_letter
import pytest

from fwmigrate.vendors.fortigate.derived import build_derived_views
from fwmigrate.vendors.fortigate.export import export_excel
from fwmigrate.vendors.fortigate.export.excel import (
    _additional_source_settings,
    _additional_settings,
    _build_additional_settings,
    _build_fast_workbook,
    _ExcelContext,
    _excel_safe,
    _interface_source_values,
    _lookup_source_header,
    _model_rows,
    _normalized_source_values,
    _overlay_safe_raw,
    _write_source_inventory_sheet,
)
from fwmigrate.source_reporting.excel_lifecycle import new_report_workbook, report_workbook, save_report_workbook
from fwmigrate.vendors.fortigate.export.excel_schema import SHEET_HEADERS, SHEET_ORDER
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.validation.validator import validate_config
from fwmigrate.vendors.fortigate.model.policy import FGPolicy
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.source_reporting import ExcelExportProfile
from fwmigrate.source_reporting import ExcelExportMetrics


def test_source_inventory_repeated_text_keeps_cell_safety_and_overflow_coordinates():
    output = io.BytesIO()
    long_value = "a" * 32768
    rows = [(" =1+1", "\x01", long_value)] * 2
    with report_workbook(new_report_workbook()) as workbook:
        _write_source_inventory_sheet(workbook, SimpleNamespace(profile=ExcelExportProfile.FULL), rows=rows)
        save_report_workbook(workbook, output)
    output.seek(0)

    restored = load_workbook(output)
    inventory = restored["FortiGate Source Inventory"]
    overflow = restored["Text Overflow"]
    for row in (4, 5):
        assert inventory[f"A{row}"].value == "' =1+1"
        assert inventory[f"A{row}"].data_type == "s"
        assert inventory[f"B{row}"].value == r"\u0001"
        assert f"!C{row}" in inventory[f"C{row}"].value
        parts = [values[4] for values in overflow.iter_rows(min_row=4, values_only=True)
                 if values[1] == f"C{row}"]
        assert "".join(parts) == long_value
    restored.close()


_SAMPLE_CONFIG = r"""
config system global
    set hostname "FG-TEST"
end

config system interface
    edit "wan-dhcp"
        set mode dhcp
    next
    edit "wan-pppoe"
        set mode pppoe
        set pppoe-username "source-user"
    next
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
        set allowaccess ping https
        config secondaryip
            edit 1
                set ip 192.0.2.2 255.255.255.0
                set ha-priority 20
            next
        end
    next
    edit "port2"
    next
    edit "agg1"
        set type aggregate
        set member "port1" "port2"
    next
    edit "vlan100"
        set type vlan
        set interface "agg1"
        set vlanid 100
        set ip 10.100.0.1 255.255.255.0
        set ip6 2001:db8:100::1/64
    next
end

config firewall service custom
    edit "multi-port"
        set tcp-portrange 80 443
        set udp-portrange 53
    next
    edit "single-port"
        set protocol TCP
        set tcp-portrange 8443
    next
end

config firewall service group
    edit "web-services"
        set member "multi-port" "single-port"
    next
end

config firewall address
    edit "inside"
        set subnet 10.100.0.0 255.255.255.0
    next
end

config firewall ippool
    edit "pool1"
        set startip 198.51.100.10
        set endip 198.51.100.20
    next
end

config firewall vip
    edit "lb-vip"
        set type server-load-balance
        set extip 198.51.100.30
        set extintf "wan-dhcp"
        set ldb-method round-robin
        config realservers
            edit 1
                set ip 10.100.0.10
                set port 443
            next
            edit 2
                set ip 10.100.0.11
                set port 443
            next
        end
    next
end

config vpn ipsec phase1-interface
    edit "VPN-HQ"
        set interface "vlan100"
        set remote-gw 203.0.113.2
        set psksecret "do-not-export-this-secret"
    next
end

config vpn ipsec phase2-interface
    edit "VPN-subnet"
        set phase1name "VPN-HQ"
        set src-subnet 10.100.0.0 255.255.255.0
        set dst-subnet 10.200.0.0 255.255.255.0
    next
    edit "VPN-range"
        set phase1name "VPN-HQ"
        set src-start-ip 10.100.0.10
        set src-end-ip 10.100.0.20
        set dst-start-ip 10.200.0.10
        set dst-end-ip 10.200.0.20
    next
end

config firewall policy
    edit 1
        set name "A policy name that is deliberately much longer than thirty-two characters"
        set srcintf "vlan100"
        set dstintf "port1"
        set srcaddr "inside"
        set dstaddr "all"
        set service "web-services"
        set action accept
        set schedule always
        set nat enable
    next
    edit 2
        set name "Collision policy name with a shared long prefix A"
        set srcintf "vlan100"
        set dstintf "port1"
        set srcaddr "inside"
        set dstaddr "all"
        set service "multi-port"
        set action accept
        set schedule always
        set nat enable
        set ippool enable
        set poolname "pool1"
    next
    edit 3
        set name "Collision policy name with a shared long prefix B"
        set srcintf "vlan100"
        set dstintf "port1" "port2"
        set srcaddr "inside"
        set dstaddr "all"
        set service "multi-port"
        set action accept
        set schedule always
        set nat enable
    next
    edit 4
        set name "short policy"
    next
end

config firewall unsupported-section
    edit "source-only"
        set unsupported-setting "preserve-me"
        append unsupported-list "first" "second"
        unset unsupported-setting
    next
end

config user local
    edit "alice"
        set type password
        set passwd "another-do-not-export-secret"
    next
end
"""


from tests.support.workbooks import export_and_open_workbook


class ExcelReportTest(unittest.TestCase):
    def _workbook(
        self,
        config_text: str = _SAMPLE_CONFIG,
        profile: ExcelExportProfile = ExcelExportProfile.FULL,
    ):
        return export_and_open_workbook(
            "fortigate",
            config_text,
            profile=profile.value,
            source_name="sample.conf",
            read_only=False,
            data_only=False,
        )

    def test_administrator_remote_group_columns_match_preview_in_both_profiles(self):
        source = '''config user ldap
 edit directory
  set server 192.0.2.10
 next
end
config user group
 edit operators
  config match
   edit 1
    set server-name directory
    set group-name "CN=Operators"
   next
  end
 next
end
config global
 config system admin
  edit global-admin
   set vdom root
   set remote-auth enable
   set remote-group operators
  next
  edit missing-admin
   set vdom root
   set remote-auth enable
   set remote-group absent
  next
 end
end
'''
        reporter = FortiGateSourceReporter()
        analysis = reporter.analyze_source(source)
        self.assertIsNone(analysis.extracted.config.administrators[0].cli_vdom)
        self.assertEqual(["root"], analysis.extracted.config.administrators[0].vdoms)
        preview = reporter.build_preview(analysis)
        preview_by_name = {row["name"]: row for row in preview["sections"]["administrators"]}
        outputs = []
        for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
            workbook = self._workbook(source, profile)
            headers, rows = self._rows(workbook["Administrators"])
            by_name = {row[headers.index("Name")]: dict(zip(headers, row)) for row in rows}
            self.assertEqual("operators", by_name["global-admin"]["Remote Group"])
            self.assertEqual("root", by_name["global-admin"]["Remote Group VDOM"])
            self.assertEqual("resolved", by_name["global-admin"]["Remote Group Status"])
            self.assertIn("Server Name = directory", by_name["global-admin"]["LDAP Group Matches"])
            self.assertIn("Group Name = CN=Operators", by_name["global-admin"]["LDAP Group Matches"])
            self.assertIn(by_name["missing-admin"]["LDAP Group Matches"], (None, ""))
            self.assertEqual("missing", by_name["missing-admin"]["Remote Group Status"])
            self.assertIn("Missing from source", by_name["missing-admin"]["Review Reasons"])
            self.assertEqual(preview_by_name["global-admin"]["remote_group_status"], by_name["global-admin"]["Remote Group Status"])
            self.assertEqual(preview_by_name["global-admin"]["remote_group_resolved_vdom"], by_name["global-admin"]["Remote Group VDOM"])
            self.assertIn("User Groups", workbook.sheetnames)
            self.assertIn("User Group Matches", workbook.sheetnames)
            outputs.append({name: by_name[name] for name in by_name})
            workbook.close()
        self.assertEqual(outputs[0], outputs[1])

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

    def test_additional_settings_preserve_model_field_order(self):
        policy = FGPolicy(
            policy_id=101,
            name="ordered",
            action="accept",
            comments="keep-order",
            explicit_fields={"comments", "action", "name", "policy_id"},
        )

        settings = _build_additional_settings(
            policy,
            represented_fields={"name", "policy_id"},
        )
        expected = [
            field
            for field in type(policy).model_fields
            if field in {"action", "comments"}
        ]

        self.assertEqual(expected, list(settings))

    @staticmethod
    def _rows(sheet):
        headers = [sheet.cell(3, column).value for column in range(1, sheet.max_column + 1)]
        return headers, list(sheet.iter_rows(min_row=4, values_only=True))

    def test_predefined_admin_profile_and_web_proxy_are_not_flagged(self):
        workbook = self._workbook('''config system admin
    edit "built-in"
        set accprofile "super_admin"
    next
    edit "custom"
        set accprofile "missing-custom-profile"
    next
end
config firewall service custom
    edit "webproxy"
        set proxy enable
        set protocol ALL
        set tcp-portrange 0-65535:0-65535
    next
    edit "invalid-service"
        set protocol IP
        set tcp-portrange 443
    next
end
''')

        for sheet_name, identity_header, identities in (
            ("Administrators", "Name", {"built-in", "custom"}),
            ("Services", "Name", {"webproxy", "invalid-service"}),
        ):
            headers, rows = self._rows(workbook[sheet_name])
            by_name = {row[headers.index(identity_header)]: row for row in rows}
            for name in identities - {"custom", "invalid-service"}:
                self.assertEqual("EXTRACTED", by_name[name][headers.index("Analysis Status")])
                self.assertFalse(by_name[name][headers.index("Review Reasons")])

        admin_headers, admins = self._rows(workbook["Administrators"])
        custom = next(row for row in admins if row[admin_headers.index("Name")] == "custom")
        self.assertEqual("REVIEW_REQUIRED", custom[admin_headers.index("Analysis Status")])
        self.assertIn("missing-custom-profile", custom[admin_headers.index("Review Reasons")])

        service_headers, services = self._rows(workbook["Services"])
        invalid = next(row for row in services if row[service_headers.index("Name")] == "invalid-service")
        self.assertEqual("REVIEW_REQUIRED", invalid[service_headers.index("Analysis Status")])
        self.assertIn("inactive for protocol IP", invalid[service_headers.index("Review Reasons")])

        _, review_rows = self._rows(workbook["Review Required"])
        review_text = " ".join(str(row) for row in review_rows)
        self.assertNotIn("super_admin", review_text)
        self.assertNotIn("webproxy", review_text)
        self.assertIn("missing-custom-profile", review_text)

    def test_repeated_interface_edit_exports_one_extracted_interface(self):
        workbook = self._workbook('''config system interface
    edit "INFUAT-BIBDUAT"
        set type tunnel
        set snmp-index 34
        set interface "wan1"
    next
    edit "INFUAT-BIBDUAT"
        set snmp-index 11
    next
end
''')

        headers, rows = self._rows(workbook["Interfaces"])
        interfaces = [row for row in rows if str(row[headers.index("Name")]).endswith("INFUAT-BIBDUAT")]
        self.assertEqual(len(interfaces), 1)
        self.assertNotIn("Multiple explicit objects", str(interfaces[0][headers.index("Review Reasons")]))

        _, review_rows = self._rows(workbook["Review Required"])
        interface_reviews = [row for row in review_rows if "INFUAT-BIBDUAT" in str(row)]
        self.assertFalse(any("Multiple explicit objects" in str(row) for row in interface_reviews))

    def test_additional_settings_are_stable_across_repeated_exports(self):
        source = _SAMPLE_CONFIG + r'''
config firewall policy
    edit 101
        set name "deterministic-policy"
        set custom-policy-option "policy-marker"
    next
end
config vpn ipsec phase1-interface
    edit "deterministic-tunnel"
        set custom-tunnel-option "tunnel-marker"
    next
end
config vpn ipsec phase2-interface
    edit "deterministic-phase2"
        set phase1name "deterministic-tunnel"
        set custom-phase2-option "phase2-marker"
    next
end
config firewall vip
    edit "deterministic-vip"
        config realservers
            edit 1
                set ip 10.0.0.1
                set custom-realserver-option "realserver-marker"
            next
        end
    next
end
config system accprofile
    edit "deterministic-profile"
        set custom-profile-option "profile-marker"
        config fwgrp-permission
            set policy read-write
            set custom-permission-option "permission-marker"
        end
    next
end
config ips sensor
    edit "deterministic-sensor"
        config entries
            edit 9
                set rule 100
                set custom-entry-option "entry-marker"
            next
        end
    next
end
'''
        first = self._workbook(source)
        second = self._workbook(source)
        sheets = (
            "Policies", "VPN Tunnels", "VPN Phase 2", "VIP Real Servers",
            "Admin Profiles", "Admin Profile Permissions", "IPS Sensor Entries",
        )
        for name in sheets:
            self.assertEqual(
                list(first[name].iter_rows(values_only=True)),
                list(second[name].iter_rows(values_only=True)),
                name,
            )
        expected_markers = {
            "Policies": "policy-marker",
            "VPN Tunnels": "tunnel-marker",
            "VPN Phase 2": "phase2-marker",
            "VIP Real Servers": "realserver-marker",
            "Admin Profiles": "profile-marker",
            "Admin Profile Permissions": "permission-marker",
            "IPS Sensor Entries": "entry-marker",
        }
        for name, marker in expected_markers.items():
            values = [
                str(cell.value)
                for row in first[name].iter_rows()
                for cell in row
                if cell.value is not None
            ]
            self.assertTrue(any(marker in value for value in values), name)
        policy_headers, policy_rows = self._rows(first["Policies"])
        policy_row = next(
            row for row in policy_rows
            if row[policy_headers.index("Policy Name")] == "deterministic-policy"
        )
        settings = str(policy_row[policy_headers.index("Additional Settings")])
        self.assertIn("custom_policy_option = policy-marker", settings)
        for visible_field in ("srcintf", "dstintf", "srcaddr", "dstaddr", "service", "action"):
            self.assertNotIn(f"{visible_field} =", settings)

    def test_additional_settings_preserve_unknown_source_order(self):
        workbook = self._workbook('''config firewall policy
    edit 101
        set name "ordered"
        set future-z last
        set future-a first
    next
end
''')
        headers, rows = self._rows(workbook["Policies"])
        row = next(row for row in rows if row[headers.index("Policy Name")] == "ordered")
        settings = str(row[headers.index("Additional Settings")])

        self.assertLess(settings.index("future_z"), settings.index("future_a"))

    def test_policy_additional_settings_use_field_coverage_not_value_equality(self):
        from fwmigrate.vendors.fortigate.export.excel import _VISIBLE_MODEL_FIELDS_BY_SHEET

        policy = FGPolicy(
            policy_id=101,
            name="covered-policy",
            action="accept",
            nat64="accept",
            explicit_fields={"policy_id", "name", "action", "nat64"},
            raw_extra={"custom-policy-option": "keep", "future-option": "unknown"},
        )
        settings = _additional_settings(
            policy,
            represented_fields=_VISIBLE_MODEL_FIELDS_BY_SHEET["Policies"],
        )

        self.assertNotIn("policy_id", settings)
        self.assertNotIn("name", settings)
        self.assertNotIn("action", settings)
        self.assertEqual("accept", settings["nat64"])
        self.assertEqual("keep", settings["custom_policy_option"])
        self.assertEqual("unknown", settings["future_option"])
        self.assertEqual(
            ["custom_policy_option", "future_option", "nat64"],
            list(settings),
        )

    def test_excel_safe_scalar_and_nested_values(self):
        class Choice(Enum):
            VALUE = "plain"

        @dataclass
        class Entry:
            name: str
            enabled: bool

        self.assertIsNone(_excel_safe(None))
        self.assertEqual("plain", _excel_safe("plain"))
        for value in ("=1+1", "+cmd", "-cmd", "@cmd"):
            self.assertEqual("'" + value, _excel_safe(value))
        self.assertEqual("Yes", _excel_safe(True))
        self.assertEqual("No", _excel_safe(False))
        self.assertEqual(7, _excel_safe(7))
        self.assertEqual(1.5, _excel_safe(1.5))
        self.assertEqual("plain", _excel_safe(Choice.VALUE))
        self.assertEqual("name = edge\nenabled = Yes", _excel_safe(Entry("edge", True)))
        self.assertEqual("key = value", _excel_safe({"key": "value"}))
        self.assertEqual("a\nb", _excel_safe(["a", "b"]))
        self.assertEqual("a\nb", _excel_safe(("a", "b")))
        self.assertEqual({"a", "b"}, set(_excel_safe({"a", "b"}).splitlines()))
        self.assertEqual(
            "nested = child = value",
            _excel_safe({"nested": {"child": "value"}}),
        )

    def test_interface_source_cache_is_safe_and_returns_defensive_copies(self):
        source = _SAMPLE_CONFIG.replace(
            'set pppoe-username "source-user"',
            'set pppoe-username "source-user"\n        set pppoe-password "raw-interface-secret"',
        )
        extracted = extract_fortigate_config(parse_fortigate_config(source))
        derived = build_derived_views(extracted.config)
        validation = validate_config(extracted.config, derived=derived)
        context = _ExcelContext(
            extracted=extracted,
            derived=derived,
            validation=validation,
            profile=ExcelExportProfile.FAST,
            source_name="sample.conf",
        )

        first = _interface_source_values(context, vdom="root", name="wan-pppoe")
        first["pppoe_password"] = "caller mutation"
        second = _interface_source_values(context, vdom="root", name="wan-pppoe")

        self.assertEqual("[REDACTED]", second["pppoe_password"])
        self.assertNotIn("raw-interface-secret", repr(context._interface_safe_source_cache))

    def test_overlay_safe_raw_does_not_sanitize_again(self):
        import fwmigrate.vendors.fortigate.export.excel_common as fg_excel_common

        row = {}
        with pytest.MonkeyPatch.context() as monkeypatch:
            monkeypatch.setattr(
                fg_excel_common,
                "sanitize_source_attributes",
                lambda *args, **kwargs: self.fail("already-safe source was sanitized again"),
            )
            _overlay_safe_raw(row, {"description": "safe"}, ("Description",))
        self.assertEqual("safe", row["Description"])

    def test_source_header_aliases_normalize_case_and_separators(self):
        values = {
            "ALLOWACCESS": "ping",
            "auto-negotiate": "hyphen",
            "auto_negotiate": "underscore",
            "future-key": "preserve",
        }
        normalized = _normalized_source_values(values)

        self.assertEqual(
            ("ping", "ALLOWACCESS"),
            _lookup_source_header("Management Access", values, normalized),
        )
        self.assertEqual(
            ("underscore", "auto_negotiate"),
            _lookup_source_header("Auto Negotiate", values, normalized),
        )
        conflicting = {"comment": "fallback", "description": "preferred"}
        self.assertEqual(
            ("preferred", "description"),
            _lookup_source_header("Description", conflicting),
        )
        self.assertEqual(
            ["auto-negotiate", "future-key"],
            list(
                _additional_source_settings(
                    values,
                    {"Management Access": "ping", "Auto Negotiate": "underscore"},
                    ("Management Access", "Auto Negotiate"),
                )
            ),
        )

    def test_formula_like_source_text_is_exported_as_literal(self):
        workbook = self._workbook('''config firewall address
    edit "=1+1"
        set subnet 192.0.2.1 255.255.255.255
    next
end
''')
        sheet = workbook["Addresses"]
        headers, rows = self._rows(sheet)
        name_index = headers.index("Name")
        row_index = next(index for index, row in enumerate(rows, start=4) if str(row[name_index]).lstrip("'") == "=1+1")
        cell = sheet.cell(row_index, name_index + 1)

        self.assertNotEqual("f", cell.data_type)
        self.assertEqual("=1+1", str(cell.value).lstrip("'"))

    def test_ipv6_source_families_reach_their_workbook_rows(self):
        workbook = self._workbook('''config router static6
    edit 21
        set dst 2001:db8:1::/64
    next
end
config firewall ippool6
    edit v6-pool
        set startip 2001:db8::10
        set nat46 enable
    next
end
config firewall vip6
    edit v6-vip
        set extip 2001:db8::1
        set nat64 enable
    next
end
config firewall vipgrp6
    edit v6-group
        set member v6-vip
    next
end
''')
        for sheet_name, identity_header, identity in (
            ("Routes", "Route ID", 21),
            ("IP Pools", "Name", "v6-pool"),
            ("Virtual IPs", "Name", "v6-vip"),
            ("VIP Groups", "Name", "v6-group"),
        ):
            headers, rows = self._rows(workbook[sheet_name])
            row = next(row for row in rows if row[headers.index(identity_header)] == identity)
            self.assertEqual("ipv6", row[headers.index("Address Family")], sheet_name)

    def test_full_excel_static_route_coverage_scopes_shared_ids_by_family(self):
        workbook = self._workbook('''config router static
    edit 1
        set dst 192.0.2.0 255.255.255.0
    next
    edit 2
        set dst 198.51.100.0 255.255.255.0
    next
end
config router static6
    edit 1
        set dst 2001:db8::/64
    next
end
''')

        route_headers, route_rows = self._rows(workbook["Routes"])
        routes = [
            (row[route_headers.index("Route ID")], row[route_headers.index("Address Family")])
            for row in route_rows
        ]
        self.assertEqual([(1, "ipv4"), (2, "ipv4"), (1, "ipv6")], routes)

        coverage_headers, coverage_rows = self._rows(workbook["Extraction Coverage"])
        coverage = {row[coverage_headers.index("Source Section")]: row for row in coverage_rows}
        for path, count in (("router static", 2), ("router static6", 1)):
            row = coverage[path]
            self.assertEqual(count, row[coverage_headers.index("Source Records")])
            self.assertEqual(count, row[coverage_headers.index("Typed Objects")])
            self.assertEqual(0, row[coverage_headers.index("Model Gaps")])

    def test_ssl_vpn_client_secret_presence_reaches_workbook(self):
        workbook = self._workbook('''config vpn ssl client
    edit remote
        set psk client-secret
    next
end
''')
        clients, client_rows = self._rows(workbook["SSL VPN Clients"])
        self.assertEqual("Yes", client_rows[0][clients.index("PSK Configured")])

    def test_policy_based_ipsec_rows_keep_their_source_family(self):
        workbook = self._workbook('''config vpn ipsec phase1
    edit policy-vpn
        set interface wan1
        set psksecret policy-secret
    next
end
config vpn ipsec phase2
    edit policy-child
        set phase1name policy-vpn
        set src-addr-type subnet
        set src-subnet 10.1.0.0 255.255.255.0
    next
end
''')
        phase1_headers, phase1_rows = self._rows(workbook["Policy IPsec Phase 1"])
        phase1 = next(row for row in phase1_rows if row[phase1_headers.index("Name")] == "policy-vpn")
        self.assertEqual("Yes", phase1[phase1_headers.index("PSK Configured")])
        phase2_headers, phase2_rows = self._rows(workbook["Policy IPsec Phase 2"])
        phase2 = next(row for row in phase2_rows if row[phase2_headers.index("Name")] == "policy-child")
        self.assertEqual("10.1.0.0-10.1.0.255", phase2[phase2_headers.index("Source Range")])


    def test_phase2_lifetimes_and_dhcp_ranges_are_exported(self):
        source = _SAMPLE_CONFIG + r'''
config vpn ipsec phase2-interface
    edit "P2-LIFETIME"
        set phase1name "VPN-HQ"
        set keylifeseconds 3600
        set keylifekbs 10240
        set protocol 17
        set src-port 500
        set dst-port 4500
    next
end
config system dhcp server
    edit 1
        set interface "port1"
        config exclude-range
            edit 10
                set start-ip 192.0.2.100
                set end-ip 192.0.2.110
                set lease-time 600
            next
        end
    next
end
'''
        workbook = self._workbook(source)

        headers, rows = self._rows(workbook["VPN Phase 2"])
        row = next(row for row in rows if row[headers.index("Name")] == "P2-LIFETIME")
        self.assertEqual(3600, row[headers.index("Key Lifetime Seconds")])
        self.assertEqual(10240, row[headers.index("Key Lifetime KB")])
        self.assertNotIn("Keylife Seconds", headers)
        self.assertNotIn("Keylife KB", headers)
        self.assertEqual(17, row[headers.index("Protocol")])
        self.assertEqual(500, row[headers.index("Source Port")])
        self.assertEqual(4500, row[headers.index("Destination Port")])

        headers, rows = self._rows(workbook["DHCP Exclude Ranges"])
        excluded = next(row for row in rows if row[headers.index("Range ID")] == 10)
        self.assertEqual((1, "port1", "192.0.2.100", "192.0.2.110", 600, "root"), tuple(
            excluded[headers.index(column)]
            for column in ("Server ID", "Interface", "Start IP", "End IP", "Lease Time", "VDOM")
        ))

        self.assertIn("DHCP Exclude Ranges", SHEET_ORDER)
        self.assertIn("DHCP Exclude Ranges", SHEET_HEADERS)
        self.assertIn("DHCP Exclude Ranges", workbook.sheetnames)

    def test_vpn_phase1_ike_fields_are_exported_without_defaults_or_secrets(self):
        source = r'''
config vpn ipsec phase1-interface
    edit "VPN-IKE-TEST"
        set interface "wan1"
        set type static
        set remote-gw 203.0.113.10
        set ike-version 2
        set mode main
        set authmethod signature
        set authmethod-remote psk
        set proposal aes256-sha256 aes128-sha256
        set dhgrp 14 19
        set keylife 28800
        set nattraversal forced
        set dpd on-idle
        set dpd-retrycount 5
        set dpd-retryinterval 10
        set local-gw 192.0.2.1
        set localid "site-a"
        set localid-type fqdn
        set peerid "site-b"
        set certificate "vpn-cert"
        set eap enable
        set psksecret-remote "TEST-SECRET-DO-NOT-EXPORT"
    next
end
'''
        extracted = extract_fortigate_config(
            parse_fortigate_config(source),
        )
        item = extracted.config.ipsec_phase1[0]
        self.assertEqual("2", item.ike_version)
        self.assertEqual("main", item.mode)
        self.assertEqual("signature", item.authmethod)
        self.assertEqual("psk", item.authmethod_remote)
        self.assertEqual(["aes256-sha256", "aes128-sha256"], item.proposal)
        self.assertEqual([14, 19], item.dhgrp)
        self.assertEqual(28800, item.keylife)
        self.assertEqual("forced", item.nattraversal)
        self.assertEqual("on-idle", item.dpd)
        self.assertEqual(5, item.dpd_retrycount)
        self.assertEqual("10", item.dpd_retryinterval)
        self.assertEqual("site-a", item.localid)
        self.assertEqual("fqdn", item.localid_type)
        self.assertEqual("site-b", item.peerid)
        self.assertEqual(["vpn-cert"], item.certificate)
        self.assertTrue(item.psk_configured)
        self.assertNotIn("TEST-SECRET-DO-NOT-EXPORT", str(item.model_dump()))
        self.assertNotIn("TEST-SECRET-DO-NOT-EXPORT", str(item.raw_extra))

        workbook = self._workbook(source)
        headers, rows = self._rows(workbook["VPN Tunnels"])
        self.assertNotIn("Proposal", headers)
        self.assertNotIn("DH Groups", headers)
        self.assertNotIn("Key Lifetime", headers)
        self.assertNotIn("DPD", headers)
        for header in (
            "IKE Version", "IKE Mode", "Authentication Method",
            "Remote Authentication Method", "PSK Configured",
            "Phase 1 Proposal", "Phase 1 DH Groups", "Key Lifetime (Seconds)",
            "NAT Traversal", "DPD Mode", "DPD Retry Count", "DPD Retry Interval",
            "Local ID", "Local ID Type", "Peer ID", "Certificate",
        ):
            self.assertIn(header, headers)
        self.assertTrue(workbook["VPN Tunnels"].column_dimensions[
            get_column_letter(headers.index("Additional Settings") + 1)
        ].hidden)
        row = rows[0]
        self.assertEqual("2", row[headers.index("IKE Version")])
        self.assertEqual("main", row[headers.index("IKE Mode")])
        self.assertEqual("signature", row[headers.index("Authentication Method")])
        self.assertEqual("psk", row[headers.index("Remote Authentication Method")])
        self.assertEqual("Yes", row[headers.index("PSK Configured")])
        self.assertEqual("aes256-sha256\naes128-sha256", row[headers.index("Phase 1 Proposal")])
        self.assertEqual("14\n19", row[headers.index("Phase 1 DH Groups")])
        self.assertEqual(28800, row[headers.index("Key Lifetime (Seconds)")])
        self.assertEqual(5, row[headers.index("DPD Retry Count")])
        self.assertEqual("10", row[headers.index("DPD Retry Interval")])
        self.assertIn("eap", str(row[headers.index("Additional Settings")]))
        self.assertNotIn("TEST-SECRET-DO-NOT-EXPORT", str(row))

    def test_vpn_phase1_missing_ike_fields_remain_blank(self):
        workbook = self._workbook(
            """
config vpn ipsec phase1-interface
    edit "MINIMAL"
        set interface "wan1"
    next
end
"""
        )
        headers, rows = self._rows(workbook["VPN Tunnels"])
        row = rows[0]
        for header in (
            "IKE Version", "Key Lifetime (Seconds)", "NAT Traversal",
            "DPD Retry Count",
        ):
            self.assertIsNone(row[headers.index(header)])
        self.assertEqual("Not explicitly configured", row[headers.index("PSK Configured")])

    def test_ips_source_fields_and_nested_exemptions(self):
        source = r'''
config ips sensor
    edit "ips-sensor"
        config entries
            edit 42
                set rule 1001
                set cve CVE-2026-0001
                set default-action pass
                set default-status enable
                set action block
                set status enable
                set last-modified "2026-01-02 03:04:05"
                set custom-option "preserve-me"
                config exempt-ip
                    edit 7
                        set src-ip 192.0.2.10
                        set dst-ip 198.51.100.10
                    next
                end
            next
        end
    next
end
'''
        extracted = extract_fortigate_config(
            parse_fortigate_config(source),
        )
        entry = extracted.config.ips_sensors[0].entries[0]
        self.assertEqual("2026-01-02 03:04:05", entry.last_modified)
        self.assertEqual("pass", entry.default_action)
        self.assertEqual("enable", entry.default_status)
        self.assertEqual("block", entry.action)
        self.assertEqual("enable", entry.status)
        self.assertEqual([(7, "192.0.2.10", "198.51.100.10")], [
            (item.id, item.src_ip, item.dst_ip) for item in entry.exempt_ips
        ])

        workbook = self._workbook(source)
        headers, rows = self._rows(workbook["IPS Sensor Entries"])
        self.assertIn("Default Action Filter", headers)
        self.assertIn("Default Status Filter", headers)
        self.assertIn("Last Modified Filter", headers)
        self.assertNotIn("Default Action", headers)
        self.assertNotIn("Default Status", headers)
        self.assertIn("Action", headers)
        self.assertIn("Status", headers)
        self.assertIn("Additional Settings", headers)
        self.assertTrue(workbook["IPS Sensor Entries"].column_dimensions[
            get_column_letter(headers.index("Additional Settings") + 1)
        ].hidden)
        row = rows[0]
        self.assertEqual("pass", row[headers.index("Default Action Filter")])
        self.assertEqual("enable", row[headers.index("Default Status Filter")])
        self.assertEqual("block", row[headers.index("Action")])
        self.assertEqual("enable", row[headers.index("Status")])
        self.assertEqual("2026-01-02 03:04:05", row[headers.index("Last Modified Filter")])
        self.assertEqual("root", row[headers.index("VDOM")])
        self.assertIn("preserve-me", str(row[headers.index("Additional Settings")]))

        headers, rows = self._rows(workbook["IPS Exempt IPs"])
        self.assertEqual(1, len(rows))
        row = rows[0]
        self.assertEqual("ips-sensor", row[headers.index("Sensor")])
        self.assertEqual(42, row[headers.index("Entry ID")])
        self.assertEqual(7, row[headers.index("Exempt IP ID")])
        self.assertEqual("192.0.2.10", row[headers.index("Source IP")])
        self.assertEqual("198.51.100.10", row[headers.index("Destination IP")])
        self.assertEqual("root", row[headers.index("VDOM")])

    def test_ntp_config_settings_are_separate_from_servers(self):
        workbook = self._workbook(
            """
            config system ntp
                set ntpsync enable
                set server-mode enable
                set interface "port1" "port4"
            end
            """
        )

        settings_headers, settings_rows = self._rows(workbook["NTP Settings"])
        self.assertNotIn("Object", settings_headers)
        self.assertEqual(
            {row[settings_headers.index("Setting")] for row in settings_rows},
            {"ntpsync", "server_mode", "interface"},
        )
        self.assertTrue(all(row[settings_headers.index("Analysis Status")] == "EXTRACTED" for row in settings_rows))
        self.assertTrue(all(not row[settings_headers.index("Review Reasons")] for row in settings_rows))
        server_headers, server_rows = self._rows(workbook["NTP Servers"])
        self.assertEqual(server_rows, [])
        self.assertEqual(
            list(SHEET_HEADERS["NTP Servers"]),
            server_headers,
        )

    def test_unnamed_settings_do_not_inherit_vdom_validation_issues(self):
        workbook = self._workbook('''config system global
    set hostname firewall
end
config system dns
    set primary 192.0.2.53
    set secondary 192.0.2.54
end
config system ntp
    set ntpsync enable
    set server-mode enable
end
config firewall service custom
    edit "invalid-service"
        set protocol ALL
        set tcp-portrange 80
    next
end
''')

        for sheet_name in ("DNS Settings", "NTP Settings"):
            headers, rows = self._rows(workbook[sheet_name])
            self.assertTrue(rows, sheet_name)
            self.assertTrue(all(row[headers.index("Analysis Status")] == "EXTRACTED" for row in rows), sheet_name)
            self.assertTrue(all(not row[headers.index("Review Reasons")] for row in rows), sheet_name)

        headers, rows = self._rows(workbook["DNS Settings"])
        self.assertEqual({"primary", "secondary"}, {row[headers.index("Setting")] for row in rows})

        headers, rows = self._rows(workbook["Services"])
        service = next(row for row in rows if row[headers.index("Name")] == "invalid-service")
        self.assertEqual("REVIEW_REQUIRED", service[headers.index("Analysis Status")])

        headers, rows = self._rows(workbook["Review Required"])
        self.assertTrue(any("invalid-service" in str(row) for row in rows))

    def test_ntp_server_objects_use_server_ids(self):
        workbook = self._workbook(
            """
            config system ntp
                config ntpserver
                    edit 1
                        set server "192.0.2.10"
                    next
                    edit 2
                        set server "192.0.2.20"
                    next
                end
            end
            """
        )

        headers, rows = self._rows(workbook["NTP Servers"])
        server_id = headers.index("Server ID")
        setting = headers.index("Setting")
        value = headers.index("Value")
        source_path = headers.index("Source Path")
        self.assertEqual(
            {(row[server_id], row[setting], row[value], row[source_path]) for row in rows},
            {
                ("1", "server", "192.0.2.10", "system ntp ntpserver"),
                ("2", "server", "192.0.2.20", "system ntp ntpserver"),
            },
        )

    def test_ntp_settings_and_servers_do_not_duplicate_rows(self):
        workbook = self._workbook(
            """
            config system ntp
                set ntpsync enable
                config ntpserver
                    edit 1
                        set server "192.0.2.10"
                    next
                end
            end
            """
        )

        settings_headers, settings_rows = self._rows(workbook["NTP Settings"])
        server_headers, server_rows = self._rows(workbook["NTP Servers"])
        self.assertEqual(
            [(row[settings_headers.index("Setting")], row[settings_headers.index("Value")]) for row in settings_rows],
            [("ntpsync", "enable")],
        )
        self.assertEqual(
            [(row[server_headers.index("Setting")], row[server_headers.index("Value")]) for row in server_rows],
            [("server", "192.0.2.10")],
        )

    def test_source_and_topology_contract(self):
        workbook = self._workbook()
        interfaces, rows = self._rows(workbook["Interfaces"])
        name = interfaces.index("Name")
        display_name = interfaces.index("Display Name")
        names = [row[name] for row in rows]
        labels = [row[display_name] for row in rows]
        self.assertEqual(
            {"agg1", "port1", "port2", "vlan100", "VPN-HQ", "wan-dhcp", "wan-pppoe"},
            set(names),
        )
        by_name = {row[name]: row for row in rows}
        self.assertEqual(["◆ agg1", "├─ ● port1", "├─ ● port2", "└─ ▣ vlan100", "   └─ ◈ VPN-HQ", "● wan-dhcp", "● wan-pppoe"], labels)
        self.assertEqual("dhcp", by_name["wan-dhcp"][interfaces.index("Addressing Mode")])
        self.assertIsNone(by_name["port2"][interfaces.index("Addressing Mode")])
        self.assertEqual("agg1", by_name["vlan100"][interfaces.index("Parent Interface")])
        self.assertEqual("port1\nport2", by_name["vlan100"][interfaces.index("Physical Interfaces")])
        self.assertLess(names.index("agg1"), names.index("port1"))
        self.assertLess(names.index("port1"), names.index("port2"))
        self.assertLess(names.index("port2"), names.index("vlan100"))
        self.assertLess(names.index("vlan100"), names.index("VPN-HQ"))
        vpn = by_name["VPN-HQ"]
        self.assertEqual("vlan100", vpn[interfaces.index("Parent Interface")])
        self.assertEqual("agg1", vpn[interfaces.index("Aggregate")])
        self.assertEqual("port1\nport2", vpn[interfaces.index("Physical Interfaces")])
        self.assertEqual("VPN-HQ\nvlan100\nagg1", vpn[interfaces.index("Topology Path")])

        secondary, rows = self._rows(workbook["Interface Secondary IPs"])
        row = rows[0]
        self.assertEqual("192.0.2.2 255.255.255.0", row[secondary.index("IP / Prefix")])
        self.assertEqual(20, row[secondary.index("HA Priority")])

        summary = workbook["Summary"]
        summary_values = {
            **{row[0]: row[1] for row in summary.iter_rows(values_only=True) if len(row) >= 2 and row[0]},
            **{row[1]: row[2] for row in summary.iter_rows(values_only=True) if len(row) >= 3 and row[1]},
        }
        self.assertEqual("FG-TEST", summary_values["Hostname"])
        self.assertEqual("Yes", summary_values["IPv6 Explicit Configuration Present"])
        extracted = extract_fortigate_config(
            parse_fortigate_config(_SAMPLE_CONFIG),
        )
        self.assertEqual(
            len(extracted.config.interfaces),
            summary_values["Source Interfaces"],
        )
        self.assertNotIn("Interfaces", summary_values)
        source_interfaces_row = next(
            row for row in range(1, summary.max_row + 1)
            if summary.cell(row, 1).value == "Source Interfaces"
        )
        self.assertEqual(
            "#'Interfaces'!A1",
            summary.cell(source_interfaces_row, 3).hyperlink.target,
        )

    def test_topology_edge_rows_remain_visible(self):
        workbook = self._workbook(
            r'''
config system interface
    edit "physical"
    next
    edit "agg-missing"
        set type aggregate
        set member "missing-member"
    next
    edit "orphan"
        set type vlan
        set interface "missing-parent"
    next
    edit "cycle-a"
        set interface "cycle-b"
    next
    edit "cycle-b"
        set interface "cycle-a"
    next
end

config vpn ipsec phase1-interface
    edit "VPN-physical"
        set interface "physical"
    next
end
''',
        )
        headers, rows = self._rows(workbook["Interfaces"])
        name = headers.index("Name")
        by_name = {row[name]: row for row in rows}
        self.assertIn("orphan", by_name)
        self.assertIn("agg-missing", by_name)
        self.assertIn("cycle-a", by_name)
        self.assertIn("cycle-b", by_name)
        self.assertEqual("▣ orphan", by_name["orphan"][headers.index("Display Name")])
        self.assertTrue(by_name["agg-missing"][headers.index("Topology Issues")])
        self.assertEqual("REVIEW_REQUIRED", by_name["cycle-a"][headers.index("Analysis Status")])
        self.assertEqual("physical", by_name["VPN-physical"][headers.index("Parent Interface")])
        self.assertLess(
            [row[name] for row in rows].index("physical"),
            [row[name] for row in rows].index("VPN-physical"),
        )

    def test_semantics_and_source_preservation(self):
        workbook = self._workbook()
        services, rows = self._rows(workbook["Derived Service Expansions"])
        service_rows = {row[services.index("Name")]: row for row in rows}
        generated = [row for row in rows if row[services.index("Source Service")] == "multi-port"]
        self.assertTrue(all(row[services.index("Generated")] == "Yes" for row in generated))
        self.assertIn("80", str(service_rows["multi-port-1"][services.index("Destination Port")]))

        groups, rows = self._rows(workbook["Derived Service Expansions"])
        group = {row[groups.index("Name")]: row for row in rows if row[groups.index("Object Type")] == "Service Group"}
        self.assertEqual("Yes", group["multi-port"][groups.index("Generated")])
        self.assertEqual("No", group["web-services"][groups.index("Generated")])

        policies, rows = self._rows(workbook["Policies"])
        self.assertIsNotNone(rows[0][policies.index("Source Name")])
        self.assertEqual(rows[0][policies.index("Source Name")], rows[0][policies.index("Policy Name")])
        self.assertIsNotNone(rows[1][policies.index("Source Name")])
        self.assertIsNotNone(rows[2][policies.index("Source Name")])
        self.assertNotEqual(
            rows[1][policies.index("Policy Name")],
            rows[2][policies.index("Policy Name")],
        )
        self.assertTrue(all(rows[index][policies.index("Policy Name")] == rows[index][policies.index("Source Name")] for index in (1, 2)))
        self.assertNotIn(
            "Normalized policy name collision",
            rows[1][policies.index("Review Reasons")] or "",
        )
        self.assertNotIn(
            "Normalized policy name collision",
            rows[2][policies.index("Review Reasons")] or "",
        )
        self.assertEqual(rows[3][policies.index("Policy Name")], rows[3][policies.index("Source Name")])
        self.assertEqual("pool1", rows[1][policies.index("IP Pool Name")])
        self.assertEqual("port1: 192.0.2.1; port2: No configured IPv4", rows[2][policies.index("SNAT Address")])

        nat, rows = self._rows(workbook["NAT Rules"])
        nat_by_rule = {row[nat.index("Rule #")]: row for row in rows}
        self.assertEqual("port1: 192.0.2.1", nat_by_rule[1][nat.index("SNAT Address")])
        self.assertEqual("198.51.100.10-198.51.100.20", nat_by_rule[2][nat.index("SNAT Address")])
        self.assertEqual("port1: 192.0.2.1; port2: No configured IPv4", nat_by_rule[3][nat.index("SNAT Address")])

        vips, rows = self._rows(workbook["Virtual IPs"])
        vip = next(row for row in rows if row[vips.index("Name")] == "lb-vip")
        self.assertEqual("round-robin", vip[vips.index("Load Balance Method")])
        self.assertEqual(2, vip[vips.index("Real Server Count")])

        phase2, rows = self._rows(workbook["VPN Phase 2"])
        by_name = {row[phase2.index("Name")]: row for row in rows}
        self.assertEqual("10.100.0.0-10.100.0.255", by_name["VPN-subnet"][phase2.index("Source Range")])
        self.assertEqual("10.100.0.10-10.100.0.20", by_name["VPN-range"][phase2.index("Source Range")])

        inventory = workbook["FortiGate Source Inventory"]
        inventory_headers, inventory_rows = self._rows(inventory)
        self.assertEqual(
            list(SHEET_HEADERS["FortiGate Source Inventory"]),
            inventory_headers,
        )
        self.assertEqual("root", inventory_rows[0][inventory_headers.index("VDOM")])
        self.assertIn(
            "port1",
            str(next(row for row in inventory_rows if row[inventory_headers.index("Setting")] == "ha-priority")[inventory_headers.index("Parent / Subsection")]),
        )
        operations = {row[inventory_headers.index("Operation")] for row in inventory_rows}
        self.assertTrue({"set", "append", "unset"}.issubset(operations))
        self.assertEqual(
            "TYPED",
            next(row for row in inventory_rows if row[inventory_headers.index("Object")] == "port2")[inventory_headers.index("Extraction Status")],
        )
        self.assertEqual(
            "SOURCE_ONLY",
            next(row for row in inventory_rows if row[inventory_headers.index("Object")] == "source-only")[inventory_headers.index("Extraction Status")],
        )
        self.assertIsNone(
            next(row for row in inventory_rows if row[inventory_headers.index("Object")] == "port2")[inventory_headers.index("Operation")],
        )
        unsupported, unsupported_rows = self._rows(workbook["Unsupported"])
        source_only = next(row for row in unsupported_rows if row[unsupported.index("Section")] == "firewall unsupported-section")
        self.assertEqual("FortiGate Source Inventory", source_only[unsupported.index("Raw Capture Location")])
        self.assertNotIn("do-not-export-this-secret", inventory_values := [cell.value for row in inventory.iter_rows() for cell in row])
        self.assertNotIn("another-do-not-export-secret", inventory_values)
        self.assertIn("2001:db8:100::1/64", inventory_values)
        self.assertIn("preserve-me", inventory_values)

        extracted = extract_fortigate_config(
            parse_fortigate_config(_SAMPLE_CONFIG),
        )
        self.assertEqual(
            sum(max(1, len(record.commands)) for record in extracted.source_objects),
            len(inventory_rows),
        )
        self.assertEqual("A4", inventory.freeze_panes)
        self.assertEqual(f"A3:{get_column_letter(inventory.max_column)}{len(inventory_rows) + 3}", inventory.auto_filter.ref)
        self.assertEqual(60, inventory.column_dimensions["I"].width)
        self.assertEqual("#'Summary'!A1", inventory["A2"].hyperlink.target)
        self.assertTrue(
            all(
                cell.fill.fill_type is None
                for row in inventory.iter_rows(min_row=4)
                for cell in row
            )
        )

        unknown_workbook = self._workbook(
            r'''
config firewall unsupported-section
    edit "unknown"
        mystery-setting "opaque"
    next
end
''',
        )
        unknown_headers, unknown_rows = self._rows(unknown_workbook["FortiGate Source Inventory"])
        self.assertIn("unknown", {row[unknown_headers.index("Operation")] for row in unknown_rows})

    def test_policy_reports_preserve_ipv4_and_ipv6_address_families(self):
        source = _SAMPLE_CONFIG + r'''
config firewall address6
    edit "SRC-V6"
        set ip6 2001:db8:1::/64
    next
    edit "DST-V6"
        set ip6 2001:db8:2::/64
    next
end
config firewall policy
    edit 60
        set srcintf "port1"
        set dstintf "port1"
        set srcaddr6 "SRC-V6"
        set dstaddr6 "DST-V6"
        set srcaddr6-negate enable
        set dstaddr6-negate disable
        set service "multi-port"
        set schedule always
        set action accept
        set nat enable
    next
    edit 61
        set srcintf "port1"
        set dstintf "port1"
        set srcaddr "inside"
        set srcaddr6 "SRC-V6"
        set dstaddr "all"
        set dstaddr6 "DST-V6"
        set service "multi-port"
        set schedule always
        set action accept
        set nat enable
    next
end
'''
        workbook = self._workbook(source)
        headers, rows = self._rows(workbook["Policies"])
        by_rule = {row[headers.index("Rule #")]: row for row in rows}
        for column in ("Source IPv6 Addresses", "Destination IPv6 Addresses"):
            self.assertIn(column, headers)
        ipv6_only = by_rule[60]
        self.assertIn(ipv6_only[headers.index("Source Addresses")], (None, ""))
        self.assertEqual("SRC-V6", ipv6_only[headers.index("Source IPv6 Addresses")])
        self.assertIn(ipv6_only[headers.index("Destination Addresses")], (None, ""))
        self.assertEqual("DST-V6", ipv6_only[headers.index("Destination IPv6 Addresses")])
        self.assertEqual("enable", ipv6_only[headers.index("Source IPv6 Address Negate")])
        self.assertEqual("disable", ipv6_only[headers.index("Destination IPv6 Address Negate")])

        mixed = by_rule[61]
        self.assertEqual("inside", mixed[headers.index("Source Addresses")])
        self.assertEqual("SRC-V6", mixed[headers.index("Source IPv6 Addresses")])
        self.assertEqual("all", mixed[headers.index("Destination Addresses")])
        self.assertEqual("DST-V6", mixed[headers.index("Destination IPv6 Addresses")])

        nat_headers, nat_rows = self._rows(workbook["NAT Rules"])
        nat_by_rule = {row[nat_headers.index("Rule #")]: row for row in nat_rows}
        self.assertEqual("SRC-V6", nat_by_rule[60][nat_headers.index("Source IPv6 Addresses")])
        self.assertEqual("DST-V6", nat_by_rule[60][nat_headers.index("Destination IPv6 Addresses")])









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

    def test_policy_order_action_origin_and_review_summary_are_traceable(self):
        workbook = self._workbook()
        policies, policy_rows = self._rows(workbook["Policies"])
        by_rule = {row[policies.index("Rule #")]: row for row in policy_rows}
        self.assertEqual([1, 2, 3, 4], [by_rule[index][policies.index("Policy Order")] for index in (1, 2, 3, 4)])
        self.assertEqual("EXPLICIT", by_rule[1][policies.index("Action Origin")])
        self.assertEqual("FORTIOS_DEFAULT", by_rule[4][policies.index("Action Origin")])

        nat_headers, nat_rows = self._rows(workbook["NAT Rules"])
        self.assertEqual(1, next(row for row in nat_rows if row[nat_headers.index("Rule #")] == 1)[nat_headers.index("Policy Order")])
        self.assertIn("Derived policy NAT view", workbook["NAT Rules"]["B2"].value)

        detail_rows = list(workbook["Review Required"].iter_rows(min_row=4, values_only=True))
        summary_rows = list(workbook["Review Summary"].iter_rows(min_row=4, values_only=False))
        summary_headers = [cell.value for cell in workbook["Review Summary"][3]]
        occurrence_index = summary_headers.index("Occurrences")
        link_index = summary_headers.index("First Detail")
        self.assertEqual(len(detail_rows), sum(row[occurrence_index].value for row in summary_rows))
        self.assertTrue(all(row[link_index].hyperlink.target.startswith("#'Review Required'!A") for row in summary_rows))

        secondary_headers, secondary_rows = self._rows(workbook["Interface Secondary IPs"])
        self.assertEqual("root", secondary_rows[0][secondary_headers.index("VDOM")])

    def test_policy_order_uses_source_sequence_not_rule_id(self):
        workbook = self._workbook('''config firewall policy
    edit 90
        set action accept
    next
    edit 2
        set action deny
    next
end
''')
        headers, rows = self._rows(workbook["Policies"])
        by_rule = {row[headers.index("Rule #")]: row for row in rows}
        self.assertEqual(1, by_rule[90][headers.index("Policy Order")])
        self.assertEqual(2, by_rule[2][headers.index("Policy Order")])




if __name__ == "__main__":
    unittest.main()


def test_multiple_nat_modes_keep_preview_and_excel_details():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source('''config firewall policy
edit 1
set nat enable
set nat64 enable
next
end
''')
    before = deepcopy(analysis.extracted.config)
    preview = reporter.build_preview(analysis)['sections']
    assert len(preview['nat']) == 2
    assert 'Multiple NAT modes' in preview['policies'][0]['review']
    assert all(entry.translation_type in preview['policies'][0]['review'] for entry in analysis.derived.nat)
    for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output)
        sheet = workbook['Policies']
        headers = [cell.value for cell in sheet[3]]
        row = dict(zip(headers, next(sheet.iter_rows(min_row=4, values_only=True))))
        assert 'Interface Address' in row['SNAT Type']
        assert 'NAT64 IP Pool' in row['SNAT Type']
        assert 'Multiple NAT modes' in row['Review Reasons']
        assert workbook['NAT Rules'].max_row == 5
    assert analysis.extracted.config == before


def test_address_values_match_preview_and_excel_without_mutation():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source('''config firewall address
edit subnet
set subnet 192.0.2.0 255.255.255.0
next
edit range
set type iprange
set subnet 192.0.2.0 255.255.255.0
set start-ip 198.51.100.1
set end-ip 198.51.100.2
next
edit dns
set type fqdn
set fqdn example.com
next
edit wildcard
set type wildcard
set wildcard 192.0.2.0 0.0.0.255
next
edit wildcard-dns
set wildcard-fqdn *.example.com
next
edit ambiguous
set subnet 192.0.2.0 255.255.255.0
set fqdn example.com
next
end
config firewall address6
edit v6
set ip6 2001:db8::/64
next
end
''')
    before = deepcopy(analysis.extracted.config)
    preview = {item['name']: item['value'] for item in reporter.build_preview(analysis)['sections']['addresses']}
    assert preview['range'] == '198.51.100.1-198.51.100.2'
    assert preview['ambiguous'] == 'Ambiguous: subnet=192.0.2.0 255.255.255.0; fqdn=example.com'
    assert preview['v6'] == '2001:db8::/64'
    for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output)
        sheet = workbook['Addresses']
        headers = [cell.value for cell in sheet[3]]
        values = {row[headers.index('Name')]: row[headers.index('Value')]
                  for row in sheet.iter_rows(min_row=4, values_only=True)}
        assert values == preview
    assert analysis.extracted.config == before


def test_native_service_rows_are_separate_from_derived_expansions():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source('''config firewall service category
edit custom-category
set comment category-comment
set future-category retained
next
end
config firewall service custom
edit mixed
set protocol TCP/UDP/SCTP
set tcp-portrange 80:1024-65535 443
set udp-portrange 53
set sctp-portrange 123
set category custom-category
set proxy disable
set fqdn example.com
set iprange 192.0.2.1-192.0.2.2
set application 123
set future-service retained
next
edit ping
set protocol ICMP
set icmptype 8
set icmpcode 0
next
end
config firewall service group
edit native-group
set member mixed ping
set proxy disable
next
end
''')
    before = deepcopy(analysis.extracted.config)
    shared = {}
    for profile in ExcelExportProfile:
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output, data_only=True)
        for name in ('Services', 'Service Groups', 'Service Categories', 'Derived Service Expansions'):
            sheet = workbook[name]
            headers = [cell.value for cell in sheet[3]]
            rows = [dict(zip(headers, row)) for row in sheet.iter_rows(min_row=4, values_only=True)]
            if name in shared:
                assert rows == shared[name]
            shared[name] = rows
        services = {row['Name']: row for row in shared['Services']}
        assert set(services) == {'mixed', 'ping'}
        assert services['mixed']['TCP Port Range'] == '80:1024-65535 443'
        assert services['mixed']['UDP Port Range'] == '53'
        assert services['mixed']['SCTP Port Range'] == '123'
        assert services['mixed']['Category'] == 'custom-category'
        assert services['mixed']['Proxy'] == 'disable'
        assert 'tcp_portrange' in services['mixed']['Source Explicit Fields']
        for value in ('example.com', '192.0.2.1-192.0.2.2', '123', 'retained'):
            assert value in services['mixed']['Additional Settings']
        assert services['ping']['ICMP Type'] == 8
        assert services['ping']['ICMP Code'] == 0
        assert [row['Name'] for row in shared['Service Groups']] == ['native-group']
        assert 'mixed' in shared['Service Groups'][0]['Members']
        assert shared['Service Categories'][0]['Description'] == 'category-comment'
        assert 'retained' in shared['Service Categories'][0]['Additional Settings']
        derived = shared['Derived Service Expansions']
        assert all(row['Origin'] == 'Derived' for row in derived)
        assert any(row['Object Type'] == 'Service Group' and row['Generated'] == 'Yes' for row in derived)
        assert any(row['Source Service'] == 'mixed' and row['Generated'] == 'Yes' for row in derived)
        if profile == ExcelExportProfile.FULL:
            assert 'Native FortiGate source objects' in workbook['Services']['B2'].value
            assert 'Derived FortiGate service transformation output' in workbook['Derived Service Expansions']['B2'].value
    assert analysis.extracted.config == before


def test_explicit_address_selectors_match_preview_and_both_workbooks():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    reporter = FortiGateSourceReporter()
    selectors = {
        'geo': ('geography', 'set country MY', 'country=MY'),
        'dynamic': ('dynamic', 'set sub-type sdn\nset sdn connector\nset filter tag=web', 'sdn=connector'),
        'interface': ('interface-subnet', 'set interface port1', 'interface=port1'),
        'mac': ('mac', 'set macaddr 00:11:22:33:44:55', '00:11:22:33:44:55'),
        'tag': ('route-tag', 'set route-tag 0', 'route-tag=0'),
        'missing': ('geography', 'set subnet 192.0.2.0 255.255.255.0', 'Unknown:'),
        'future': ('future-type', 'set future-selector retained', 'Unsupported address type:'),
    }
    source = 'config firewall address\n' + ''.join(
        f'edit {name}\nset type {kind}\n{commands}\nnext\n'
        for name, (kind, commands, _) in selectors.items()
    ) + 'end\n'
    analysis = reporter.analyze_source(source)
    before = deepcopy(analysis.extracted.config)
    preview = {item['name']: item['value'] for item in reporter.build_preview(analysis)['sections']['addresses']}
    for name, (_, _, expected) in selectors.items():
        assert expected in preview[name]
    for profile in ExcelExportProfile:
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        sheet = load_workbook(output, data_only=True)['Addresses']
        headers = [cell.value for cell in sheet[3]]
        rows = {row[0]: dict(zip(headers, row)) for row in sheet.iter_rows(min_row=4, values_only=True)}
        assert {name: row['Value'] for name, row in rows.items()} == preview
        assert all('type' in row['Source Explicit Fields'] for row in rows.values())
        assert 'retained' in rows['future']['Additional Settings']
        assert rows['missing']['Analysis Status'] == 'REVIEW_REQUIRED'
        assert rows['future']['Analysis Status'] == 'REVIEW_REQUIRED'
    assert analysis.extracted.config == before


def test_duplicate_policy_identity_does_not_guess_nat_associations():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source('''config firewall policy
edit 0
set name ordinary
set nat enable
next
edit 0
set name translated
set nat64 enable
next
end
''')
    preview = reporter.build_preview(analysis)['sections']
    assert len(preview['nat']) == 2
    assert all('Ambiguous policy identity' in row['review'] for row in preview['policies'])
    for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbook = load_workbook(output)
        sheet = workbook['Policies']
        headers = [cell.value for cell in sheet[3]]
        for values in sheet.iter_rows(min_row=4, values_only=True):
            row = dict(zip(headers, values))
            assert row['SNAT Type'] is None
            assert 'Ambiguous policy identity' in row['Review Reasons']
        assert workbook['NAT Rules'].max_row == 5


@pytest.mark.parametrize("profile", [ExcelExportProfile.FAST, ExcelExportProfile.FULL])
def test_empty_routing_containers_do_not_export_phantom_configuration_rows(profile):
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source("config router bgp\nend\nconfig router ospf\nend\n")
    output = io.BytesIO()
    reporter.export_excel(analysis, output, profile=profile)
    output.seek(0)
    workbook = load_workbook(output, read_only=True)
    try:
        # Workbook schemas may retain an empty sheet, but no VDOM-only data row.
        for sheet_name in ("BGP Configuration", "OSPF Configuration"):
            if sheet_name in workbook.sheetnames:
                rows = list(workbook[sheet_name].iter_rows(min_row=4, values_only=True))
                assert not any(any(value is not None for value in row) for row in rows)
        assert not analysis.extracted.config.router_bgp
        assert not analysis.extracted.config.router_ospf
    finally:
        workbook.close()
