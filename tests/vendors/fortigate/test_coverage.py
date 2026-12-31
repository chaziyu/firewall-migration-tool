from __future__ import annotations

import io
import unittest
from types import SimpleNamespace

from openpyxl import load_workbook
from fwmigrate.vendors.fortigate.derived import build_derived_views
from fwmigrate.vendors.fortigate.export import export_excel
from fwmigrate.vendors.fortigate.export.excel_schema import SHEET_HEADERS
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.extraction.coverage import (
    TypedSourceObject,
    build_typed_source_inventory,
    build_typed_source_identity_index,
    extraction_status,
    find_typed_source_object,
    supports_path,
)
from fwmigrate.vendors.fortigate.extraction.source_inventory import SourceObjectRecord
from fwmigrate.vendors.fortigate.model.common.scope import FGSourceScope
from fwmigrate.vendors.fortigate.model.common.source_identity import FGSourceIdentity
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.source_reporting import ExcelExportProfile
from fwmigrate.vendors.fortigate.validation.validator import validate_config
from fwmigrate.vendors.fortigate.relationships.references.internet_service import resolve_internet_service_name
from fwmigrate.vendors.fortigate.relationships.topology.sdwan import resolve_sdwan_service_sla


class CoverageAccountingTest(unittest.TestCase):
    def _report(self, source: str, profile: ExcelExportProfile = ExcelExportProfile.FULL):
        extracted = extract_fortigate_config(parse_fortigate_config(source))
        derived = build_derived_views(extracted.config)
        output = io.BytesIO()
        export_excel(
            extracted=extracted,
            derived=derived,
            validation=validate_config(extracted.config, derived=derived),
            output=output,
            profile=profile,
        )
        output.seek(0)
        return extracted, load_workbook(output, data_only=False)

    @staticmethod
    def _rows(sheet):
        headers = [sheet.cell(3, column).value for column in range(1, sheet.max_column + 1)]
        return headers, list(sheet.iter_rows(min_row=4, values_only=True))

    @staticmethod
    def _record(parent_objects):
        return SourceObjectRecord(
            vdom="root",
            source_path="nested",
            object_name="child",
            parent_objects=parent_objects,
            values={},
            explicit_fields=(),
            unset_fields=(),
            commands=(),
            start_line_number=None,
            end_line_number=None,
        )

    def test_typed_identity_index_preserves_nested_parents_and_first_match(self):
        first_model = SimpleNamespace(name="first")
        second_model = SimpleNamespace(name="second")
        inventory = {
            "nested": (
                TypedSourceObject(FGSourceIdentity(FGSourceScope(kind="vdom", vdom="root"), "nested", "child", ("parent-a",)), first_model),
                TypedSourceObject(FGSourceIdentity(FGSourceScope(kind="vdom", vdom="root"), "nested", "child", ("parent-b",)), second_model),
                TypedSourceObject(FGSourceIdentity(FGSourceScope(kind="vdom", vdom="root"), "nested", "child", ("parent-a",)), second_model),
            )
        }
        identity_index = build_typed_source_identity_index(inventory)

        self.assertIsNone(find_typed_source_object(identity_index, self._record(("parent-a",))))
        self.assertIs(second_model, find_typed_source_object(identity_index, self._record(("parent-b",))).model)

    def test_static_route_coverage_is_scoped_by_address_family(self):
        source = '''config router static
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
'''
        extracted, workbook = self._report(source)
        headers, rows = self._rows(workbook["Extraction Coverage"])
        coverage = {row[headers.index("Source Section")]: row for row in rows}

        for path, count in (("router static", 2), ("router static6", 1)):
            row = coverage[path]
            self.assertEqual(count, row[headers.index("Source Records")])
            self.assertEqual(count, row[headers.index("Typed Objects")])
            self.assertEqual(0, row[headers.index("Model Gaps")])
        self.assertEqual(3, len(extracted.config.routing.static_routes))
        validation = validate_config(extracted.config, derived=build_derived_views(extracted.config))
        validation_text = str(validation).lower()
        self.assertNotIn("duplicate route", validation_text)

    def test_source_report_sections_keep_nested_identity_and_scope(self):
        source = '''config vdom
    edit root
        config system sdwan
            config health-check
                edit probe-a
                    config sla
                        edit 1
                            set latency-threshold 80
                        next
                        edit 2
                            set latency-threshold 140
                        next
                    end
                next
            end
            config health-check
                edit probe-b
                    config sla
                        edit 2
                            set jitter-threshold 15
                        next
                    end
                next
            end
            config service
                edit 12
                    config sla
                        edit probe-a
                            set id 2
                        next
                    edit probe-a
                        next
                        edit missing-check
                            set id 9
                        next
                    end
                next
                edit 13
                    set health-check probe-a
                next
            end
        end
        config firewall DoS-policy
            edit 7
                set status enable
                config anomaly
                    edit tcp_syn_flood
                        set status enable
                        set threshold malformed
                        set action block
                        set log enable
                    next
                end
            next
            edit 8
                config anomaly
                    edit udp_flood
                        set action pass
                    next
                end
            next
        end
        config firewall shaping-policy
            edit 40
                set traffic-shaper shared
                set traffic-shaper-reverse reverse-only
                set per-ip-shaper shared
            next
            edit 10
                set traffic-shaper absent
            next
        end
        config firewall shaper traffic-shaper
            edit shared
                set guaranteed-bandwidth 700
                set maximum-bandwidth 1200
                set bandwidth-unit kbps
            next
            edit reverse-only
                set maximum-bandwidth 2000
                set bandwidth-unit mbps
            next
        end
        config firewall shaper per-ip-shaper
            edit shared
                set max-bandwidth 99
                set bandwidth-unit kbps
            next
        end
        config firewall internet-service-name
            edit Cloud-A
                set internet-service-id 1001
            next
            edit Invalid-ID
                set internet-service-id bad
            next
        end
        config firewall policy
            edit 15
                set internet-service enable
                set internet-service-name Cloud-A
                set internet-service-src enable
                set internet-service-src-name Cloud-A
            next
            edit 16
                set status disable
                set internet-service disable
                set internet-service-name Cloud-A
            next
            edit 17
                set internet-service enable
                set internet-service-name Missing-Catalog-Entry
            next
        end
    next
    edit branch
        config system sdwan
            config health-check
                edit probe-a
                    config sla
                        edit 2
                            set packetloss-threshold 4
                        next
                    end
                next
            end
            config service
                edit 12
                    config sla
                        edit probe-a
                            set id 2
                        next
                    end
                next
            end
        end
        config firewall DoS-policy
            edit 7
                set status disable
            next
        end
        config firewall internet-service-name
            edit Cloud-A
                set internet-service-id 2002
            next
        end
        config firewall policy
            edit 15
                set internet-service enable
                set internet-service-name Cloud-A
            next
        end
    next
end
'''
        extracted = extract_fortigate_config(parse_fortigate_config(source))
        config = extracted.config
        root, branch = config.network.sdwan_settings
        self.assertEqual("probe-a", root.health_checks[0].sla[1].health_check)
        self.assertEqual(["Resolved", "Missing health check"], [
            resolve_sdwan_service_sla(root, item)[0] for item in root.services[0].sla
        ])
        self.assertEqual(140, resolve_sdwan_service_sla(root, root.services[0].sla[0])[1].latency_threshold)
        self.assertEqual("Resolved", resolve_sdwan_service_sla(branch, branch.services[0].sla[0])[0])
        self.assertEqual(["probe-a"], root.services[1].health_check)
        self.assertIsNone(config.firewall.dos_policies[0].anomalies[0].threshold)
        self.assertEqual("malformed", config.firewall.dos_policies[0].anomalies[0].raw_extra["unparsed_threshold"])
        self.assertEqual(["block", "pass"], [policy.anomalies[0].action for policy in config.firewall.dos_policies[:2]])
        self.assertEqual([40, 10], [item.policy_id for item in config.network.shaping_policies])
        self.assertEqual([1, 2], [item.order for item in config.network.shaping_policies])
        self.assertEqual(1001, config.objects.internet_service_names[0].internet_service_id)
        self.assertIsNone(config.objects.internet_service_names[1].internet_service_id)
        self.assertIsNone(config.firewall.dos_policies[1].status)
        self.assertEqual([], config.firewall.dos_policies[2].anomalies)
        self.assertEqual("probe-a", root.services[0].sla[0].health_check)
        self.assertEqual(["enable", "disable"], [config.firewall.firewall_policies[0].internet_service, config.firewall.firewall_policies[1].internet_service])
        references = build_derived_views(config).references
        self.assertEqual(1001, resolve_internet_service_name(references, vdom="root", name="Cloud-A")[1].internet_service_id)
        self.assertEqual(2002, resolve_internet_service_name(references, vdom="branch", name="Cloud-A")[1].internet_service_id)
        self.assertEqual("Invalid ID", resolve_internet_service_name(references, vdom="root", name="Invalid-ID")[0])
        self.assertEqual("Unavailable", resolve_internet_service_name(references, vdom="root", name="Missing-Catalog-Entry")[0])
        unresolved_slas = [item for item in build_derived_views(config).broken_references if item.source_kind == "sdwan_rule"]
        self.assertEqual(1, len(unresolved_slas))
        self.assertTrue(all(item.source_field == "sla" for item in unresolved_slas))

        identity_index = build_typed_source_identity_index(build_typed_source_inventory(config))
        for record in extracted.source_objects:
            if record.source_path in {
                "system sdwan health-check sla", "system sdwan service sla",
                "firewall DoS-policy", "firewall DoS-policy anomaly",
                "firewall shaping-policy", "firewall internet-service-name",
            }:
                typed = find_typed_source_object(identity_index, record)
                self.assertIsNotNone(typed, record.source_path)
                self.assertNotEqual("MODEL_GAP", extraction_status(supports_path(record.source_path), typed, record))

    def test_new_source_report_sheets_work_in_full_and_fast_exports(self):
        source = '''config system sdwan
    config health-check
        edit probe-a
            config sla
                edit 1
                    set latency-threshold 75
                next
                edit 2
                next
            end
        next
    end
    config service
        edit 42
            config sla
                edit probe-a
                    set id 2
                next
            end
        next
    end
end
config firewall DoS-policy
    edit 7
        set status enable
    next
    edit 8
        config anomaly
            edit tcp_syn_flood
                set status enable
                set threshold 500
                set action block
            next
        end
    next
end
config firewall shaper traffic-shaper
    edit forward
        set guaranteed-bandwidth 100
        set maximum-bandwidth 900
        set bandwidth-unit kbps
    next
    edit reverse
        set maximum-bandwidth 4
        set bandwidth-unit mbps
    next
end
config firewall shaper per-ip-shaper
    edit per-ip
        set max-bandwidth 75
        set bandwidth-unit kbps
    next
end
config firewall shaping-policy
    edit 30
        set status enable
        set traffic-shaper forward
        set traffic-shaper-reverse reverse
        set per-ip-shaper per-ip
    next
    edit 10
        set traffic-shaper absent
    next
end
config firewall internet-service-name
    edit Cloud-A
        set internet-service-id 1001
    next
end
config firewall policy
    edit 9
        set status disable
        set internet-service enable
        set internet-service-name Cloud-A
        set internet-service-src enable
        set internet-service-src-name Missing
    next
end
'''
        for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
            extracted, workbook = self._report(source, profile)
            self.assertEqual(1, workbook["SD-WAN Health Checks"].max_row - 3)
            self.assertEqual(2, workbook["SD-WAN SLA Targets"].max_row - 3)
            self.assertEqual(2, workbook["DoS Policies"].max_row - 3)
            self.assertEqual(2, workbook["Shaping Policies"].max_row - 3)
            self.assertEqual(2, workbook["Internet Service Names"].max_row - 3)
            headers, rows = self._rows(workbook["SD-WAN Rules"])
            resolution = rows[0][headers.index("SLA Target Resolution")]
            self.assertIn("Resolved", resolution)
            headers, rows = self._rows(workbook["Shaping Policies"])
            self.assertEqual("kbps", rows[0][headers.index("Forward Unit")])
            self.assertEqual("mbps", rows[0][headers.index("Reverse Unit")])
            self.assertIn("Missing", rows[1][headers.index("Reference Status")])
            headers, rows = self._rows(workbook["Policies"])
            self.assertIn("Missing", rows[0][headers.index("Source Internet Service Mapping Review")])
            summary = workbook["Summary"]
            summary_row = next(row[0].row for row in summary.iter_rows() if row[0].value == "SD-WAN SLA Targets")
            self.assertIsNotNone(summary.cell(summary_row, 3).hyperlink)


    def test_workbook_keeps_registration_model_coverage_and_raw_extra_separate(self):
        extracted, workbook = self._report('''
config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
        set mtu 1500
        set future-option preserve-me
    next
    edit "port2"
    next
end
config system dhcp server
    edit 1
        config exclude-range
            edit 4
                set start-ip 192.0.2.20
                set end-ip 192.0.2.30
            next
        end
    next
end
config firewall unsupported-section
    edit "source-only"
        set future-setting preserve-me
    next
end
''')
        coverage_headers, coverage_rows = self._rows(workbook["Extraction Coverage"])
        coverage = {row[coverage_headers.index("Source Section")]: row for row in coverage_rows}
        interface = coverage["system interface"]
        self.assertEqual("REGISTERED", interface[coverage_headers.index("Primitive Registration")])
        self.assertEqual("Extracted + Extra", interface[coverage_headers.index("Model Coverage")])
        self.assertEqual(len(extracted.config.network.interfaces), interface[coverage_headers.index("Typed Objects")])
        self.assertEqual(1, interface[coverage_headers.index("Raw Extra Objects")])
        self.assertGreaterEqual(interface[coverage_headers.index("Raw Extra Entries")], 2)
        self.assertEqual(0, interface[coverage_headers.index("Source-only Records")])

        inventory_headers, inventory_rows = self._rows(workbook["Source Inventory"])
        port1 = next(row for row in inventory_rows if row[inventory_headers.index("Object")] == "port1")
        self.assertEqual("Extracted + Extra", port1[inventory_headers.index("Extraction Status")])
        self.assertGreaterEqual(port1[inventory_headers.index("Raw Extra Entries")], 2)
        excluded = next(row for row in inventory_rows if row[inventory_headers.index("Source Path")] == "system dhcp server exclude-range")
        self.assertEqual("Extracted", excluded[inventory_headers.index("Extraction Status")])
        generic = next(row for row in inventory_rows if row[inventory_headers.index("Object")] == "source-only")
        self.assertEqual("GENERIC", generic[inventory_headers.index("Primitive Registration")])
        self.assertEqual("Source Only", generic[inventory_headers.index("Extraction Status")])
        self.assertEqual(list(SHEET_HEADERS["Source Inventory"]), inventory_headers)
        self.assertEqual(f"A3:P{len(inventory_rows) + 3}", workbook["Source Inventory"].auto_filter.ref)

        unsupported_headers, unsupported_rows = self._rows(workbook["Unsupported Source"])
        source_only = next(row for row in unsupported_rows if row[unsupported_headers.index("Section")] == "firewall unsupported-section")
        self.assertEqual("SOURCE_ONLY", source_only[unsupported_headers.index("Model Coverage")])
        self.assertNotIn("system interface", {row[unsupported_headers.index("Section")] for row in unsupported_rows})
        source_only_coverage = coverage["firewall unsupported-section"]
        self.assertEqual(1, source_only_coverage[coverage_headers.index("Source-only Records")])
        self.assertEqual(0, source_only_coverage[coverage_headers.index("Typed Objects")])
        coverage_values = [cell.value for row in workbook["Extraction Coverage"].iter_rows() for cell in row]
        self.assertNotIn("preserve-me", coverage_values)

    def test_dlp_and_automation_coverage_matches_source_identity(self):
        _, workbook = self._report('''
config dlp filepattern
    edit shared
        config entries
            edit "*.example"
                set filter-type pattern
            next
        end
    next
end
config dlp dictionary
    edit shared
        config entries
            edit 01
                set pattern example
            next
        end
    next
end
config system automation-trigger
    edit event
        config fields
            edit 1
                set value example
            next
        end
    next
end
''')
        headers, rows = self._rows(workbook["Extraction Coverage"])
        coverage = {row[headers.index("Source Section")]: row for row in rows}
        for path in ("dlp filepattern", "dlp filepattern entries", "dlp dictionary",
                     "dlp dictionary entries", "system automation-trigger fields"):
            with self.subTest(path=path):
                self.assertEqual(1, coverage[path][headers.index("Typed Objects")])
                self.assertEqual(0, coverage[path][headers.index("Model Gaps")])

    def test_fully_typed_input_counts_model_instances_not_source_records(self):
        extracted, workbook = self._report('''
config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
    edit "port2"
        set ip 192.0.2.2 255.255.255.0
    next
end
''')
        headers, rows = self._rows(workbook["Extraction Coverage"])
        row = next(item for item in rows if item[headers.index("Source Section")] == "system interface")
        self.assertEqual("REGISTERED", row[headers.index("Primitive Registration")])
        self.assertEqual("Extracted", row[headers.index("Model Coverage")])
        self.assertEqual(len(extracted.config.network.interfaces), row[headers.index("Typed Objects")])
        self.assertEqual(0, row[headers.index("Raw Extra Objects")])
        self.assertEqual(0, row[headers.index("Raw Extra Entries")])
        self.assertEqual(0, row[headers.index("Source-only Records")])

    def test_fast_omits_traceability_appendices_and_redirects_unsupported_evidence(self):
        source = '''
config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
        set future-option preserve-me
    next
    edit "port2"
    next
end
config firewall unsupported-section
    edit "source-only"
        set future-setting preserve-me
    next
end
'''
        _, full = self._report(source)
        _, fast = self._report(source, ExcelExportProfile.FAST)

        assert "Source Inventory" in full.sheetnames
        assert "Extraction Coverage" in full.sheetnames
        assert "Source Inventory" not in fast.sheetnames
        assert "Extraction Coverage" not in fast.sheetnames

        headers, rows = self._rows(fast["Unsupported Source"])
        source_only = next(row for row in rows if row[headers.index("Section")] == "firewall unsupported-section")
        assert source_only[headers.index("Raw Capture Location")] == "Full Excel export / sanitized source evidence"



if __name__ == "__main__":
    unittest.main()

from fwmigrate.vendors.fortigate.extraction.coverage import typed_source_paths
from fwmigrate.vendors.fortigate.extraction.registry import registered_sections


def test_selected_source_paths_are_registered_and_typed():
    selected_paths = {
        "router static6", "firewall ippool6", "firewall vip6", "firewall vipgrp6",
        "vpn ipsec phase1", "vpn ipsec phase2", "firewall security-policy",
        "firewall profile-protocol-options", "firewall shaper per-ip-shaper",
        "system session-helper", "vpn ssl web realm", "vpn ssl web user-bookmark",
        "vpn ssl web user-group-bookmark", "vpn ssl client", "user nac-policy",
        "firewall address6-template", "ips settings", "vpn kmip-server",
        "user krb-keytab", "router setting", "system sdn-proxy",
        "firewall on-demand-sniffer", "system affinity-interrupt", "system serial-port",
        "firewall region", "firewall vendor-mac",
    }
    registered = set(registered_sections())
    typed = typed_source_paths()

    assert selected_paths <= registered
    assert selected_paths <= typed


from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


SOURCE = '''config vdom
    edit tenant-a
        config firewall unsupported-section
            edit source-only
                set known value
                append member one
                unset comment
                mystery raw
                config tagging
                    edit tag-a
                        set color blue
                    next
                end
            next
        end
    next
end
'''


def test_inventory_preserves_source_evidence_and_provenance():
    analysis = FortiGateSourceReporter().analyze_source(SOURCE)
    records = analysis.extracted.source_objects

    assert [
        (record.vdom, record.source_path, record.object_name, record.parent_objects)
        for record in records
    ] == [
        ("tenant-a", "firewall unsupported-section", "source-only", ()),
        ("tenant-a", "firewall unsupported-section tagging", "tag-a", ("source-only",)),
    ]
    parent, nested = records
    assert parent.values == {
        "known": "value",
        "member": ["one"],
        "unknown_command:mystery": ["raw"],
    }
    assert parent.explicit_fields == ()
    assert parent.unset_fields == ("comment",)
    assert [command.operation for command in parent.commands] == ["set", "append", "unset", "unknown"]
    assert not hasattr(parent.commands[0], "vdom")
    assert not hasattr(parent.commands[0], "source_path")
    assert not hasattr(parent.commands[0], "object_name")
    assert not hasattr(parent.commands[0], "parent_objects")
    assert all(command.line_number is not None for command in parent.commands)
    assert parent.start_line_number is not None and parent.end_line_number is not None
    assert nested.values == {"color": "blue"}


def test_typed_inventory_is_read_only_and_reports_coverage_states():
    analysis = FortiGateSourceReporter().analyze_source('''config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
        set future-option keep
    next
end
''')
    config = analysis.extracted.config
    before = config.model_dump()
    inventory = build_typed_source_inventory(config)
    typed = inventory["system interface"][0]

    assert typed.model is config.network.interfaces[0]
    assert extraction_status(True, typed) == "TYPED_WITH_RAW_EXTRA"
    assert extraction_status(True, SimpleNamespace(model=SimpleNamespace(raw_extra={}))) == "TYPED"
    assert extraction_status(True, None) == "MODEL_GAP"
    assert extraction_status(False, None) == "SOURCE_ONLY"
    assert before == config.model_dump()


def test_shared_extraction_status_presentation():
    from fwmigrate.extraction.models import aggregate_record_status, extraction_status_label

    for states, label in [
        (["TYPED"], "Extracted"),
        (["TYPED", "TYPED_WITH_RAW_EXTRA"], "Extracted + Extra"),
        (["TYPED", "SOURCE_ONLY"], "Partial"),
        (["SOURCE_ONLY"], "Source Only"),
        (["TYPED", "MODEL_GAP"], "Extraction Gap"),
        (["TYPED", "PARSE_ERROR"], "Parse Error"),
        (["EMPTY_SECTION"], "Empty"),
        (["TYPED", "UNKNOWN"], "Mixed"),
    ]:
        assert extraction_status_label(aggregate_record_status(states)) == label
