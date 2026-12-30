from __future__ import annotations

import unittest

from openpyxl.utils import get_column_letter

from fwmigrate.vendors.fortigate.export.excel_schema import SHEET_HEADERS, SHEET_ORDER
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from tests.vendors.fortigate.excel.report_fixtures import ExcelReportFixture, _SAMPLE_CONFIG


class TestExcelNetworkEvidence(ExcelReportFixture, unittest.TestCase):
    def test_static_routes_show_effective_configuration_values(self):
        workbook = self._workbook("""config router static
    edit 1
        set device wan1
        set gateway 192.0.2.1
    next
    edit 2
        set dst 192.0.2.9 255.255.255.255
        set distance 20
    next
end
""")
        headers, rows = self._rows(workbook["Static Routes"])
        by_id = {row[headers.index("Route ID")]: row for row in rows if row[headers.index("Route ID")] is not None}
        self.assertEqual("0.0.0.0/0", by_id[1][headers.index("Destination")])
        self.assertEqual(10, by_id[1][headers.index("Distance")])
        self.assertEqual("192.0.2.9/32", by_id[2][headers.index("Destination")])
        self.assertEqual(20, by_id[2][headers.index("Distance")])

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
            ("Static Routes", "Route ID", 21),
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

        route_headers, route_rows = self._rows(workbook["Static Routes"])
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
        item = extracted.config.vpn.ipsec_phase1[0]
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
        headers, rows = self._rows(workbook["VPN Phase 1"])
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
        self.assertTrue(workbook["VPN Phase 1"].column_dimensions[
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
        headers, rows = self._rows(workbook["VPN Phase 1"])
        row = rows[0]
        self.assertIsNone(row[headers.index("IKE Version")])
        for header in ("Key Lifetime (Seconds)", "NAT Traversal", "DPD Retry Count"):
            self.assertNotIn(header, headers)
        self.assertEqual("Not explicitly configured", row[headers.index("PSK Configured")])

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
            len(extracted.config.network.interfaces),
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

        nat_headers, nat_rows = self._rows(workbook["Source NAT"])
        nat_by_rule = {row[nat_headers.index("Rule #")]: row for row in nat_rows}
        self.assertEqual("SRC-V6", nat_by_rule[60][nat_headers.index("Source IPv6 Addresses")])
        self.assertEqual("DST-V6", nat_by_rule[60][nat_headers.index("Destination IPv6 Addresses")])

    def test_policy_order_action_origin_and_review_summary_are_traceable(self):
        workbook = self._workbook()
        policies, policy_rows = self._rows(workbook["Policies"])
        by_rule = {row[policies.index("Rule #")]: row for row in policy_rows}
        self.assertEqual([1, 2, 3, 4], [by_rule[index][policies.index("Policy Order")] for index in (1, 2, 3, 4)])
        self.assertEqual("EXPLICIT", by_rule[1][policies.index("Action Origin")])
        self.assertEqual("FORTIOS_DEFAULT", by_rule[4][policies.index("Action Origin")])

        nat_headers, nat_rows = self._rows(workbook["Source NAT"])
        self.assertEqual(1, next(row for row in nat_rows if row[nat_headers.index("Rule #")] == 1)[nat_headers.index("Policy Order")])
        self.assertIn("Derived policy NAT view", workbook["Source NAT"]["B2"].value)

        detail_rows = list(workbook["Config Findings"].iter_rows(min_row=4, values_only=True))
        summary_rows = list(workbook["Review Summary"].iter_rows(min_row=4, values_only=False))
        summary_headers = [cell.value for cell in workbook["Review Summary"][3]]
        occurrence_index = summary_headers.index("Occurrences")
        link_index = summary_headers.index("First Detail")
        self.assertEqual(len(detail_rows), sum(row[occurrence_index].value for row in summary_rows))
        self.assertTrue(all(row[link_index].hyperlink.target.startswith("#'Config Findings'!A") for row in summary_rows))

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

