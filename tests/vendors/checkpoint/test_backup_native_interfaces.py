"""Scoped native interface evidence never replaces management configuration."""

from __future__ import annotations

import io

import pytest

from fwmigrate.collection.checkpoint.backup_native_evidence import NativeEvidence
from fwmigrate.collection.checkpoint.backup_native_interfaces import NativeInterfaceScanner, reconcile_native_interfaces
from fwmigrate.vendors.checkpoint.extraction.common import build_typed_object
from fwmigrate.vendors.checkpoint.model.gateway import CPGateway
from fwmigrate.vendors.checkpoint.models import CheckPointResponse

DOMAIN = "10000000-0000-0000-0000-000000000001"
DEVICE = "20000000-0000-0000-0000-000000000001"
OTHER = "10000000-0000-0000-0000-000000000002"


def _native(*, domain=DOMAIN, address="192.0.2.1", mtu=1500, kind="gateway",
            fields=""):
    return f"""(
 :network_objects (
  : (synthetic-private-name
   :AdminInfo (
    :chkpf_uid ("{{{DEVICE}}}")
    :ngmdomain ("{{{domain}}}")
   )
   :type ({kind})
   :interfaces (
    : (
     :officialname (eth0.10)
     :ipaddr ({address})
     :mtu ({mtu})
     :vlan_id (10)
     :macaddress (02:00:00:00:00:01)
     :vpn_trusted (false)
     :password (synthetic-private-password)
     :other (
      :mtu (9000)
     )
     {fields}
    )
   )
  )
 )
 :services (
 )
)
""".encode()


def _responses(domain=DOMAIN, **extra):
    return [{"command": "show-gateways-and-servers", "data": {"objects": [{
        "uid": DEVICE, "domain": {"uid": domain, "name": "Domain"},
        "type": "simple-gateway", "name": "Gateway",
        "interfaces": [{"name": "eth0.10", "ipv4-address": "192.0.2.1", **extra}],
    }]}}]


def _target(responses):
    return responses[0]["data"]["objects"][0]["interfaces"][0]


@pytest.mark.parametrize("batch", [1, 5, 1000])
def test_streamed_direct_native_interface_candidates(batch):
    scanner = NativeInterfaceScanner(100)
    lines = _native().splitlines()
    for i in range(0, len(lines), batch):
        scanner.consume(lines[i:i + batch])
    scanner.finish()
    assert scanner.rows[(DOMAIN, DEVICE, "eth0.10")]["attributes"] == {
        "mtu": 1500, "vlan_id": 10, "macaddress": "02:00:00:00:00:01", "vpn_trusted": False,
    }
    responses = _responses()
    counts = reconcile_native_interfaces(responses, [scanner.rows])
    assert counts["matched_interfaces"] == 1
    target = _target(responses)
    assert "backup-mtu" not in target and "backup-interface-settings" not in target
    candidate = target["backup-native-interface-evidence"]
    assert candidate["attributes"]["mtu"] == 1500
    assert candidate["semantics"] == "scoped-native-candidate-revision-unverified"
    assert "synthetic-private" not in str(responses)
    response = CheckPointResponse.model_validate(responses[0])
    gateway = build_typed_object(response, response.data["objects"][0], CPGateway)
    assert gateway.interfaces[0].backup_native_interface_evidence == candidate
    assert gateway.interfaces[0].backup_mtu is None


def _scan(data, budget=100):
    scanner = NativeInterfaceScanner(budget)
    scanner.consume(data.splitlines())
    scanner.finish()
    return scanner.rows


def test_native_candidates_require_domain_gateway_class_and_consistent_address():
    for data in (_native(domain=OTHER), _native(kind="host"), _native(address="192.0.2.99")):
        responses = _responses()
        reconcile_native_interfaces(responses, [_scan(data)])
        assert "backup-native-interface-evidence" not in _target(responses)
    missing_domain = _native().replace(b':ngmdomain ("{' + DOMAIN.encode() + b'}")', b':ngmdomain ()')
    assert not _scan(missing_domain)


def test_conflicting_values_are_withheld_and_primary_settings_remain():
    responses = _responses(**{"backup-mtu": 1400})
    counts = reconcile_native_interfaces(responses, [_scan(_native()), _scan(_native(mtu=9000))])
    assert counts["native_attribute_conflicts"] == 1
    candidate = _target(responses)["backup-native-interface-evidence"]
    assert candidate["conflicting-native-fields"] == ["mtu"]
    assert "mtu" not in candidate["attributes"]
    assert _target(responses)["backup-mtu"] == 1400

    responses = _responses(**{"backup-mtu": 1400})
    counts = reconcile_native_interfaces(responses, [_scan(_native())])
    assert counts["management_attribute_conflicts"] == 1
    assert _target(responses)["backup-native-interface-evidence"]["conflicting-management-fields"] == ["mtu"]
    assert _target(responses)["backup-mtu"] == 1400


def test_native_duplicates_and_budget_do_not_create_interfaces():
    assert _scan(_native(), 0) is None
    rows = _scan(_native())
    key = (DOMAIN, DEVICE, "eth0.10")
    responses = _responses()
    reconcile_native_interfaces(responses, [{key: None}, rows])
    assert "backup-native-interface-evidence" not in _target(responses)
    responses = _responses()
    responses[0]["data"]["objects"][0]["interfaces"].append(dict(_target(responses)))
    reconcile_native_interfaces(responses, [rows])
    assert all("backup-native-interface-evidence" not in i
               for i in responses[0]["data"]["objects"][0]["interfaces"])


def test_native_evidence_identical_copies_count_once():
    evidence = NativeEvidence()
    data = _native()
    evidence.add("scope-one", "objects", len(data), io.BytesIO(data))
    evidence.add("scope-two", "objects", len(data), io.BytesIO(data))
    responses = _responses()
    assert evidence.enrich_interfaces(responses)["matched_interfaces"] == 1
    assert _target(responses)["backup-native-interface-evidence"]["matching_distinct_members"] == 1
    assert evidence.records()[0]["byte_identical_copies"] == 2
