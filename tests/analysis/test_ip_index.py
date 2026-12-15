from __future__ import annotations

import sys

import pytest

from fwmigrate.analysis.objects.ip_index import build_ip_index
from fwmigrate.vendors.fortigate.model.source import FGAddress, FGAddressGroup, FGConfig, FGPolicy
from fwmigrate.vendors.fortigate.policy_lookup import evaluate_fortigate_policy_lookup
from fwmigrate.vendors.palo_alto.model.source import (
    PANAddress,
    PANAddressGroup,
    PANOSConfig,
    PANSecurityRule,
)
from fwmigrate.vendors.palo_alto.policy_lookup import evaluate_paloalto_policy_lookup
from fwmigrate.vendors.palo_alto.source_model import PANScope


@pytest.fixture(params=["required", "off"])
def native_mode(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    mode = request.param
    monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", mode)
    return mode


def test_ip_index_v4_v6_wildcard_and_boundaries(native_mode: str) -> None:
    records = [
        (1, "10.0.0.0/24"),
        (2, "10.0.0.5-10.0.0.20"),
        (3, "10.0.0.10 255.255.255.255"),
        (4, "192.168.1.0 255.255.255.0"),
        (5, "172.16.0.1 255.0.255.255"),  # non-contiguous wildcard
        (6, "2001:db8::/32"),
        (7, "2001:db8::10-2001:db8::20"),
        (8, "0.0.0.0/0"),
        (9, "invalid-fqdn.example.com"),
    ]
    idx = build_ip_index(records)
    if native_mode == "required":
        assert idx.is_native is True
    else:
        assert idx.is_native is False

    assert idx.query_ip("10.0.0.10") == [1, 2, 3, 8]
    assert idx.query_subnet("10.0.0.0/25") == [1, 2, 3, 8]
    assert idx.query_range("10.0.0.1", "10.0.0.4") == [1, 8]
    assert idx.query_ip("172.99.0.1") == [5, 8]
    assert idx.query_ip("172.99.1.1") == [8]
    assert idx.query_ip("2001:db8::15") == [6, 7]
    assert idx.query_ip("2001:db9::1") == []
    assert idx.query_ip("not-an-ip") == []

    batch = idx.batch_match(["192.168.1.55", "2001:db8::15", "255.255.255.255"])
    assert batch == [[4, 8], [6, 7], [8]]
    assert idx.memory_usage_bytes() > 0
    assert sys.getsizeof(idx) >= idx.memory_usage_bytes()


def test_fortigate_policy_lookup_parity(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = FGConfig(
        addresses=[
            FGAddress(name="net-a", vdom="root", subnet="10.10.0.0/16"),
            FGAddress(name="host-ex", vdom="root", subnet="10.10.1.50/32"),
            FGAddress(name="fqdn-app", vdom="root", fqdn="app.example.com"),
        ],
        address_groups=[
            FGAddressGroup(name="grp-a", vdom="root", members=["net-a"], exclude="enable", exclude_members=["host-ex"]),
        ],
        policies=[
            FGPolicy(policy_id=1, name="deny-ex", vdom="root", srcaddr=["grp-a"], dstaddr=["all"], action="deny"),
            FGPolicy(policy_id=2, name="allow-neg", vdom="root", srcaddr=["host-ex"], srcaddr_negate="enable", dstaddr=["all"], action="accept"),
            FGPolicy(policy_id=3, name="allow-inline", vdom="root", srcaddr=["10.10.1.50/32"], dstaddr=["all"], action="accept"),
        ],
    )

    for src in ("10.10.1.50", "10.10.2.10", "app.example.com"):
        monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "required")
        native_res = evaluate_fortigate_policy_lookup(cfg, src_addr=src, dst_addr="198.51.100.1")
        monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "off")
        py_res = evaluate_fortigate_policy_lookup(cfg, src_addr=src, dst_addr="198.51.100.1")
        assert native_res == py_res


def test_palo_alto_policy_lookup_parity(monkeypatch: pytest.MonkeyPatch) -> None:
    vsys1 = PANScope(kind="vsys", name="vsys1")
    cfg = PANOSConfig(
        addresses=[
            PANAddress(name="srv-1", scope=vsys1, ip_netmask="10.20.0.0/24", source_path="vsys1/address"),
            PANAddress(name="fqdn-1", scope=vsys1, fqdn="api.example.com", source_path="vsys1/address"),
        ],
        address_groups=[
            PANAddressGroup(name="grp-1", scope=vsys1, static_members=["srv-1"], source_path="vsys1/address-group"),
        ],
        security_rules=[
            PANSecurityRule(name="r1", scope=vsys1, source=["grp-1"], destination=["any"], action="allow", source_path="vsys1/security"),
            PANSecurityRule(name="r2", scope=vsys1, source=["srv-1"], negate_source="yes", destination=["any"], action="deny", source_path="vsys1/security"),
        ],
    )

    for src in ("10.20.0.5", "10.99.0.5", "api.example.com"):
        monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "required")
        native_res = evaluate_paloalto_policy_lookup(cfg, src_addr=src, dst_addr="8.8.8.8")
        monkeypatch.setenv("FWMIGRATE_NATIVE_MODE", "off")
        py_res = evaluate_paloalto_policy_lookup(cfg, src_addr=src, dst_addr="8.8.8.8")
        assert native_res == py_res
