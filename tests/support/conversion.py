"""Shared synthetic conversion fixtures for runtime tests and benchmarks."""

from __future__ import annotations

import json
from pathlib import Path

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.source_reporting.registry import source_reporters


FIXTURES = Path(__file__).parents[1] / "fixtures"

SAMPLE_ASA = b"""\
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 192.0.2.1 255.255.255.0
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.10.1 255.255.255.0
!
object network WEB_SRV
 host 10.10.10.20
!
object service HTTPS_SVC
 service tcp destination eq 443
!
access-list OUTSIDE_IN extended permit tcp any object WEB_SRV eq 443
access-group OUTSIDE_IN in interface outside
"""

FG_VALID_MAPPINGS = {
    json.dumps(["root", "vdom", "root", "vsys"], separators=(",", ":")): "vsys1",
    json.dumps(["root", "vdom", "root", "virtual_router"], separators=(",", ":")): "default",
    json.dumps(["root", "interface", "lan", "target_interface"], separators=(",", ":")): "ethernet1/1",
    json.dumps(["root", "interface", "lan", "target_zone"], separators=(",", ":")): "trust",
    json.dumps(["root", "interface", "wan", "target_interface"], separators=(",", ":")): "ethernet1/2",
    json.dumps(["root", "interface", "wan", "target_zone"], separators=(",", ":")): "untrust",
    json.dumps(["root", "zone", "trust", "target_zone"], separators=(",", ":")): "trust",
    json.dumps(["root", "zone", "untrust", "target_zone"], separators=(",", ":")): "untrust",
}


def conversion_entry(vendor: str, raw: bytes, name: str) -> AnalysisResult:
    analysis = source_reporters.get(vendor).analyze_source(raw.decode("utf-8", errors="replace"))
    return AnalysisResult(
        evidence_id=f"ev-{vendor}",
        source_digest=f"digest-{vendor}",
        source_name=name,
        source_vendor=vendor,
        analysis=analysis,
    )


def cp_bundle(*, multi_domain=False):
    responses = [
        {
            "command": "show-packages",
            "data": {
                "objects": [
                    {
                        "uid": "pkg-1",
                        "name": "Standard",
                        "access-layers": [{"uid": "layer-1", "name": "Network"}],
                    }
                ]
            },
        },
        {
            "command": "show-hosts",
            "data": {
                "objects": [
                    {"uid": "h-web", "name": "Web_Srv", "ipv4-address": "10.0.0.10"},
                    {"uid": "h-pub", "name": "Pub_Web", "ipv4-address": "198.51.100.10"},
                    {"uid": "h-snat", "name": "Nat_Pool_Host", "ipv4-address": "198.51.100.20"},
                ]
            },
        },
        {
            "command": "show-networks",
            "data": {
                "objects": [
                    {"uid": "n-lan", "name": "LAN_Net", "subnet4": "10.0.0.0", "mask-length4": 24},
                    {"uid": "n-dmz", "name": "DMZ_Net", "subnet4": "10.1.0.0", "mask-length4": 24},
                ]
            },
        },
        {
            "command": "show-address-ranges",
            "data": {
                "objects": [
                    {"uid": "r-1", "name": "Guest_Range", "ipv4-address-first": "10.2.0.10", "ipv4-address-last": "10.2.0.20"},
                ]
            },
        },
        {
            "command": "show-dns-domains",
            "data": {
                "objects": [
                    {"uid": "d-1", "name": "api.example.com", "is-sub-domain": False},
                ]
            },
        },
        {
            "command": "show-groups",
            "data": {
                "objects": [
                    {"uid": "g-servers", "name": "App_Servers", "members": ["h-web", "n-dmz"]},
                ]
            },
        },
        {
            "command": "show-services-tcp",
            "data": {
                "objects": [
                    {"uid": "s-app", "name": "TCP_8443", "port": "8443"},
                ]
            },
        },
        {
            "command": "show-services-udp",
            "data": {
                "objects": [
                    {"uid": "s-dns", "name": "UDP_5353", "port": "5353"},
                ]
            },
        },
        {
            "command": "show-service-groups",
            "data": {
                "objects": [
                    {"uid": "sg-1", "name": "App_Svcs", "members": ["s-app", "s-dns"]},
                ]
            },
        },
        {
            "command": "show-access-rulebase",
            "package": "Standard",
            "layer": "Network",
            "data": {
                "rulebase": [
                    {
                        "uid": "r-allow",
                        "rule-number": 1,
                        "name": "Allow_App",
                        "enabled": True,
                        "source": [{"uid": "n-lan", "name": "LAN_Net"}],
                        "destination": [{"uid": "h-web", "name": "Web_Srv"}],
                        "service": [{"uid": "s-app", "name": "TCP_8443"}],
                        "action": {"name": "Accept"},
                    },
                    {
                        "uid": "r-http",
                        "rule-number": 2,
                        "name": "Deny_HTTP",
                        "enabled": True,
                        "source": [{"uid": "g-servers", "name": "App_Servers"}],
                        "destination": [{"name": "Any"}],
                        "service": [{"name": "http"}],
                        "action": {"name": "Drop"},
                    },
                    {
                        "uid": "r-disabled",
                        "rule-number": 3,
                        "name": "Disabled_Rule",
                        "enabled": False,
                        "source": [{"name": "Any"}],
                        "destination": [{"name": "Any"}],
                        "service": [{"name": "Any"}],
                        "action": {"name": "Accept"},
                    },
                ]
            },
        },
        {
            "command": "show-nat-rulebase",
            "package": "Standard",
            "data": {
                "rulebase": [
                    {
                        "uid": "nat-hide",
                        "rule-number": 1,
                        "name": "Hide_LAN",
                        "enabled": True,
                        "method": "hide",
                        "original-source": [{"uid": "n-lan", "name": "LAN_Net"}],
                        "original-destination": [{"name": "Any"}],
                        "translated-source": [{"uid": "h-snat", "name": "Nat_Pool_Host"}],
                    },
                    {
                        "uid": "nat-dnat",
                        "rule-number": 2,
                        "name": "DNAT_Web",
                        "enabled": False,
                        "method": "static",
                        "original-source": [{"name": "Any"}],
                        "original-destination": [{"uid": "h-pub", "name": "Pub_Web"}],
                        "translated-destination": [{"uid": "h-web", "name": "Web_Srv"}],
                    },
                ]
            },
        },
        {
            "command": "gaia/cli",
            "gateway": "cp-gw1",
            "data": {
                "cli_text": "\n".join(
                    [
                        "set interface eth0 ipv4-address 10.0.0.1 mask-length 24",
                        "set interface eth0 state on",
                        "set interface eth1 ipv4-address 198.51.100.1 mask-length 24",
                        "set interface eth1 state on",
                        "set static-route 172.16.0.0/16 nexthop gateway address 10.0.0.254 on",
                    ]
                )
            },
        },
    ]
    bundle = {
        "format": "checkpoint-export-v1",
        "api-version": "1.8.1",
        "responses": responses,
        "collection_completeness": {
            "show-hosts": {"command": "show-hosts", "status": "SUCCESS_WITH_DATA", "complete": True},
            "show-networks": {"command": "show-networks", "status": "SUCCESS_WITH_DATA", "complete": True},
            "show-access-rulebase": {"command": "show-access-rulebase", "package": "Standard", "layer": "Network", "status": "SUCCESS_WITH_DATA", "complete": True},
            "show-nat-rulebase": {"command": "show-nat-rulebase", "package": "Standard", "status": "SUCCESS_WITH_DATA", "complete": True},
        },
    }
    if multi_domain:
        for resp in bundle["responses"]:
            if resp["command"] == "show-hosts":
                resp["domain"] = "Corp"
        bundle["responses"].append(
            {
                "command": "show-hosts",
                "domain": "Branch",
                "data": {"objects": [{"uid": "h-br", "name": "Branch_Host", "ipv4-address": "10.99.0.1"}]},
            }
        )
    return bundle
