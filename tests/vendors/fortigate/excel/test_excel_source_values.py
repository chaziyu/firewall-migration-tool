from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

import unittest

from openpyxl.utils import get_column_letter
import pytest

from fwmigrate.vendors.fortigate.derived import build_derived_views

from fwmigrate.vendors.fortigate.export.excel import _additional_source_settings, _additional_settings, _build_additional_settings, _ExcelContext, _excel_safe, _interface_source_values, _lookup_source_header, _normalized_source_values, _overlay_safe_raw

from fwmigrate.vendors.fortigate.export.excel_schema import SHEET_HEADERS
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.validation.validator import validate_config
from fwmigrate.vendors.fortigate.model.policy import FGPolicy
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.source_reporting import ExcelExportProfile
from tests.vendors.fortigate.excel.report_fixtures import ExcelReportFixture, _SAMPLE_CONFIG


class TestExcelSourceValues(ExcelReportFixture, unittest.TestCase):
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
