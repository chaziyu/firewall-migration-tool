from __future__ import annotations

import unittest

from openpyxl.utils import get_column_letter

from fwmigrate.vendors.fortigate.export.excel_schema import SHEET_HEADERS, SHEET_ORDER
from tests.support.workbooks import export_and_open_workbook

_MINIMAL_CONFIG = '''config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
end
'''


class ExcelReportTest(unittest.TestCase):
    def _workbook(self, config_text: str = _MINIMAL_CONFIG):
        return export_and_open_workbook(
            "fortigate",
            config_text,
            source_name="sample.conf",
            read_only=False,
            data_only=False,
        )
    @staticmethod
    def _rows(sheet):
        headers = [sheet.cell(3, column).value for column in range(1, sheet.max_column + 1)]
        return headers, list(sheet.iter_rows(min_row=4, values_only=True))
    def test_workbook_order_headers_and_removed_sheets(self):
        workbook = self._workbook()
        diagnostic_sheets = ["Diagnostic Coverage", "Diagnostic Inventory"]
        ordered = [name for name in SHEET_ORDER if name in workbook.sheetnames]
        self.assertEqual([*ordered, *[name for name in diagnostic_sheets if name in workbook.sheetnames]], workbook.sheetnames)
        self.assertNotIn("Policies", workbook.sheetnames)
        self.assertNotIn("VPN Phase 1", workbook.sheetnames)
        self.assertNotIn("Managed Switch Ports", workbook.sheetnames)
        removed = {
            "System Settings", "Session Helpers", "Router Settings", "IPS Settings",
            "Per-IP Shapers",
            "SSL VPN Host Checks", "SSL VPN Host Check Items", "User Group Guests",
            "Kerberos Keytabs", "KMIP Servers", "SDN Proxies",
            "IPv6 Address Templates", "On-Demand Sniffers", "Affinity Interrupts",
            "Serial Ports", "Firewall Regions", "Vendor MACs",
            "Schedules",
            "SSL VPN Bookmark Owners", "SSL VPN Bookmarks",
            "Address Group Tags", "Local-In Policies",
            "Policy Routes", "Routing Protocol Settings",
            "Session TTL Settings", "Session TTL Overrides", "SD-WAN SLAs", "SD-WAN Duplication",
            "SD-WAN Neighbors", "SD-WAN Rule SLAs",
            "SSL VPN Bookmark Groups", "LDAP Servers", "RADIUS Servers",
            "TACACS+ Servers", "SAML Servers", "FSSO Servers", "FortiTokens",
            "Identity Server Endpoints", "Extraction Evidence", "Firewall Policy Source Settings",
            "Interface Source Settings", "Interface Nested Configuration",
        }
        self.assertTrue(removed.isdisjoint(SHEET_ORDER))
        self.assertTrue(removed.isdisjoint(SHEET_HEADERS))
        self.assertTrue(removed.isdisjoint(workbook.sheetnames))
        summary = workbook["Summary"]
        navigation = {summary.cell(row, 5).value for row in range(4, summary.max_row + 1)}
        inventory = {summary.cell(row, 1).value for row in range(12, summary.max_row + 1)}
        self.assertTrue(removed.isdisjoint(navigation))
        self.assertTrue(removed.isdisjoint(inventory))
        self.assertIn("Source Inventory", workbook.sheetnames)
        self.assertNotIn("FortiGate Source Configuration", workbook.sheetnames)
        for sheet_name in workbook.sheetnames:
            if sheet_name in {"Summary", "Diagnostic Coverage", "Diagnostic Inventory"}:
                continue
            sheet = workbook[sheet_name]
            headers, rows = self._rows(sheet)
            self.assertEqual([header for header in SHEET_HEADERS[sheet_name] if header in headers], headers, sheet_name)
            if sheet_name not in {"Config Findings", "Review Summary", "Extraction Coverage", "Source Inventory"}:
                self.assertTrue(rows, sheet_name)
    def test_presentation_and_review_contract(self):
        workbook = self._workbook()
        interfaces = workbook["Interfaces"]
        self.assertEqual("B4", interfaces.freeze_panes)
        self.assertEqual("17324D", interfaces["A1"].fill.fgColor.rgb[-6:])
        self.assertEqual("0F766E", interfaces["A3"].fill.fgColor.rgb[-6:])
        interface_headers, _ = self._rows(interfaces)
        self.assertIn("Source Explicit Fields", interface_headers)
        if "Additional Settings" in interface_headers:
            self.assertTrue(interfaces.column_dimensions[get_column_letter(interface_headers.index("Additional Settings") + 1)].hidden)
        self.assertTrue(interfaces.column_dimensions[get_column_letter(interface_headers.index("Source Explicit Fields") + 1)].hidden)
        self.assertTrue(interfaces.auto_filter.ref.startswith("A3:"))
        self.assertEqual("#'Summary'!A1", interfaces["A2"].hyperlink.target)

        for sheet_name in workbook.sheetnames:
            if sheet_name in {"Summary", "Diagnostic Coverage", "Diagnostic Inventory"}:
                continue
            sheet = workbook[sheet_name]
            headers, _ = self._rows(sheet)
            for column, header in enumerate(headers, start=1):
                if header in {"Source Explicit Fields", "Additional Settings"}:
                    self.assertTrue(sheet.column_dimensions[get_column_letter(column)].hidden)

        review, rows = self._rows(workbook["Config Findings"])
        for row in rows:
            self.assertTrue(row[review.index("VDOM")])
            self.assertTrue(row[review.index("Field")])
    def test_removed_legacy_target_columns(self):
        workbook = self._workbook()
        self.assertNotIn("System Settings", workbook.sheetnames)
        self.assertNotIn("Source Address (Original)", SHEET_HEADERS["Policies"])
        self.assertNotIn("Check Point Pool Object Type", SHEET_HEADERS["IP Pools"])
        self.assertNotIn("WildFire", SHEET_HEADERS["Security Profiles"])
