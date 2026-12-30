"""Tests for FortiGate object evidence ownership and edge resolution."""

from __future__ import annotations

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.application.source.object_evidence import address_rows, build_usage
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.vendors.fortigate import object_evidence as fg_evidence

SAMPLE = b"""#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0
config firewall address
    edit "shared-name"
        set subnet 10.2.0.0 255.255.255.0
    next
    edit "v6-net"
        set ip6 2001:db8::/32
    next
end
config firewall addrgrp
    edit "shared-name"
        set member "v6-net"
    next
end
config firewall policy
    edit 1
        set name "ambig-pol"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "shared-name"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""


def test_fortigate_object_evidence_delegates_to_vendor_owner():
    register_builtin_source_reporters()
    deps = build_application_dependencies(source_reporters=source_reporters, use_cache=False)
    entry = SourceIntakeService(deps).analyze(SourceInput(vendor="fortigate", raw_bytes=SAMPLE, filename="oe.conf"))

    app_rows = list(address_rows(entry))
    vendor_rows = list(fg_evidence.address_rows(entry.analysis.extracted))
    assert app_rows == vendor_rows
    assert {row["name"] for row in app_rows} == {"shared-name", "v6-net"}

    usage = build_usage(entry)
    edges = fg_evidence.fortigate_edges(entry.analysis.extracted.config, entry.analysis.derived.references)
    ambiguous = [e for e in edges if e["configured_name"] == "shared-name"]
    assert ambiguous
    assert all(e["resolution_status"] == "ambiguous" for e in ambiguous)
    assert all(e["target_object_id"] is None for e in ambiguous)
    assert usage is not None
