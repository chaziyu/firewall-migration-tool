"""Family-specific source objects share collections without losing their identities."""

import json

import pytest
from pydantic import ValidationError

from fwmigrate.collection import CollectedSource, CollectionPart, CollectionStatus
from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot
from fwmigrate.vendors.fortigate.extraction.coverage import build_typed_source_inventory
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.model.common.scope import FGSourceScope
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS
from fwmigrate.vendors.fortigate.model.nat.vip import FGVIP
from fwmigrate.vendors.fortigate.model.nat.vip_ipv6 import FGIPv6VIP
from fwmigrate.vendors.fortigate.model.network.dhcp import FGDHCPServer
from fwmigrate.vendors.fortigate.model.network.dhcp_ipv6 import FGDHCPv6Server
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind, build_reference_index
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.transform.address_families import ipv4_vips, ipv6_vips


SOURCE = """config firewall vip6
    edit same
        set extip 2001:db8::1
        set mappedip 2001:db8:1::1
        set vendor-setting retained
    next
end
config firewall vip
    edit same
        set extip 192.0.2.1
        set mappedip 10.0.0.1 10.0.0.2
        config realservers
            edit 1
                set ip 10.0.0.3
            next
        end
    next
end
config firewall vipgrp
    edit group
        set member same
    next
end
config firewall vipgrp6
    edit group
        set member same
    next
end
config system dhcp server
    edit 1
        config exclude-range
            edit 2
                set start-ip 10.0.0.2
                set end-ip 10.0.0.3
            next
        end
        config reserved-address
            edit 3
                set ip 10.0.0.4
            next
        end
    next
end
config system dhcp6 server
    edit 1
        config prefix-range
            edit 2
                set start-prefix 2001:db8:1::
                set end-prefix 2001:db8:2::
                set prefix-length 64
            next
        end
        config options
            edit 3
                set code 23
            next
        end
    next
end
"""


def test_family_collections_preserve_types_evidence_and_round_trip():
    config = extract_fortigate_config(parse_fortigate_config(SOURCE)).config
    v4, v6 = config.nat.vips
    assert isinstance(v4, FGVIP) and isinstance(v6, FGIPv6VIP)
    assert v4.mappedip == ["10.0.0.1", "10.0.0.2"]
    assert v4.realservers[0].ip == "10.0.0.3"
    assert v6.mappedip == "2001:db8:1::1"
    assert v6.raw_extra["vendor-setting"] == "retained"
    dhcp4, dhcp6 = config.network.dhcp_servers
    assert isinstance(dhcp4, FGDHCPServer) and isinstance(dhcp6, FGDHCPv6Server)
    assert dhcp4.exclude_ranges[0].end_ip == "10.0.0.3"
    assert dhcp4.reserved_addresses[0].ip == "10.0.0.4"
    assert dhcp6.prefix_ranges[0].prefix_length == 64
    assert dhcp6.options[0].code == 23
    restored = FortiGateConfig.model_validate_json(config.model_dump_json())
    assert restored.model_dump() == config.model_dump()
    assert isinstance(restored.nat.vips[1], FGIPv6VIP)
    assert isinstance(restored.network.dhcp_servers[1], FGDHCPv6Server)
    assert ipv4_vips(config) == (v4,) and ipv6_vips(config) == (v6,)


@pytest.mark.parametrize("field", ["vips", "vip_groups", "ip_pools", "dhcp_servers"])
def test_mapping_requires_family_discriminator(field):
    with pytest.raises(ValidationError):
        FortiGateConfig.model_validate({COLLECTION_DOMAINS[field]: {field: [{"name": "missing-family"}]}})
    with pytest.raises(ValidationError):
        FortiGateConfig.model_validate({COLLECTION_DOMAINS[field]: {field: [{"address_family": "unknown"}]}})


@pytest.mark.parametrize("field", ["vips_ipv6", "vip_groups_ipv6", "ip_pools_ipv6", "dhcp_servers_ipv6"])
def test_unversioned_split_model_payload_is_not_a_runtime_input(field):
    config = FortiGateConfig.model_validate({field: [{"name": "obsolete"}]})
    assert field not in config.model_dump()
    assert not any(getattr(getattr(config, domain), field_name) for domain, field_name in (
        ("nat", "vips"), ("nat", "vip_groups"), ("nat", "ip_pools"), ("network", "dhcp_servers"),
    ))


def test_reference_visibility_keeps_family_and_scope_separate():
    global_scope = FGSourceScope(kind="global")
    unknown_scope = FGSourceScope(kind="unknown")
    config = FortiGateConfig(nat={"vips": [
        FGVIP(name="same", vdom="root"),
        FGIPv6VIP(name="same", vdom="root"),
        FGIPv6VIP(name="same", vdom="branch"),
        FGVIP(name="global-only", source_scope=global_scope),
        FGIPv6VIP(name="unknown", source_scope=unknown_scope),
    ]})
    index = build_reference_index(config)
    assert index.get(ReferenceKind.VIP, vdom="root", name="same") is config.nat.vips[0]
    assert index.get(ReferenceKind.VIP6, vdom="root", name="same") is config.nat.vips[1]
    assert index.get(ReferenceKind.VIP6, vdom="branch", name="same") is config.nat.vips[2]
    assert index.get(ReferenceKind.VIP, vdom="branch", name="same") is None
    assert index.get(ReferenceKind.VIP, vdom="root", name="global-only") is None
    assert index.get(ReferenceKind.VIP6, vdom="root", name="unknown") is None


def test_coverage_and_reports_keep_native_paths_and_parent_ids():
    config = extract_fortigate_config(parse_fortigate_config(SOURCE)).config
    inventory = build_typed_source_inventory(config)
    for path, parent, child in (
        ("firewall vip realservers", "same", "1"),
        ("system dhcp server exclude-range", "1", "2"),
        ("system dhcp server reserved-address", "1", "3"),
        ("system dhcp6 server prefix-range", "1", "2"),
        ("system dhcp6 server options", "1", "3"),
    ):
        assert len(inventory[path]) == 1
        identity = inventory[path][0].identity
        assert identity.parent_objects == (parent,)
        assert identity.object_name == child
    for path in ("firewall vip", "firewall vip6", "firewall vipgrp", "firewall vipgrp6",
                 "system dhcp server", "system dhcp6 server"):
        assert len(inventory[path]) == 1
    reporter = FortiGateSourceReporter()
    preview = reporter.build_preview(reporter.analyze_source(SOURCE))
    assert preview["summary"]["objects"]["vips"] == 2
    assert preview["summary"]["objects"]["dhcp_servers"] == 1
    assert preview["summary"]["objects"]["dhcp6_servers"] == 1
    assert [row["address_family"] for row in preview["sections"]["vips"]] == ["ipv4", "ipv6"]
    assert "address_family" not in preview["sections"]["dhcp6_servers"][0]


def test_snapshot_reextracts_both_families_from_native_source():
    snapshot = make_snapshot(CollectedSource(
        "fortigate", SOURCE, "synthetic.conf", "ssh", CollectionStatus.SUCCESS,
        {}, (CollectionPart("running-config", "SUCCESS", True, 1),),
    ))
    restored = parse_snapshot(json.dumps(snapshot).encode())
    reporter = FortiGateSourceReporter()
    before = reporter.analyze_source(SOURCE).extracted.config
    after = reporter.analyze_source(restored.source_text).extracted.config
    assert after.model_dump() == before.model_dump()


def test_structural_family_cannot_be_overridden_by_cli_evidence():
    source = """config system dhcp server
    edit 7
        set address-family ipv6
        set lease-time invalid
        unset status
    next
end
"""
    config = extract_fortigate_config(parse_fortigate_config(source)).config
    server = config.network.dhcp_servers[0]
    assert isinstance(server, FGDHCPServer)
    assert server.address_family == "ipv4"
    assert server.raw_extra["address-family"] == "ipv6"
    assert server.raw_extra["unparsed_lease-time"] == "invalid"
    assert server.is_unset("status")
    assert "address_family" not in server.explicit_fields
