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


def test_unclosed_native_section_withholds_candidates():
    data = _native().split(b" :services", 1)[0].removesuffix(b" )\n")
    assert _scan(data) is None


def test_archive_enrichment_keeps_revision_unverified_and_survives_reporting():
    import gzip
    import json
    import tarfile

    from fwmigrate.collection.checkpoint.backup_archive import read_checkpoint_backup
    from fwmigrate.vendors.checkpoint.source_report import CheckPointSourceReporter

    revision = f"{DOMAIN}\t0\t1\t10\tf"
    dump = (
        f"COPY domainversion (domainid, currentversion) FROM stdin;\n{DOMAIN}\t5\n\\.\n"
        "COPY accessctrlrule_data (objid, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;\n\\.\n"
        "COPY dleobjectderef_data (objid, name, cpmitype, cpmitable, fwset, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;\n"
        f"{DEVICE}\tGateway\tgateway\tnetwork_objects\t:interfaces (: (:name (eth0.10) :ipaddr (192.0.2.1)))\t{revision}\n\\.\n"
    ).encode()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, data in (
            ("var/opt/synthetic/fw1/conf/objects_5_0.C", _native()),
            ("var/log/mgmt_backup_dump_gaia.gz", gzip.compress(dump)),
        ):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    stream.seek(0)
    source = read_checkpoint_backup(stream)
    assert "synthetic-private" not in source.source_text
    bundle = json.loads(source.source_text)
    records = next(r["data"]["objects"] for r in bundle["responses"]
                   if r["command"] == "backup/native-evidence")
    coverage = next(r for r in records if r["type"] == "backup-native-interface-coverage")
    assert coverage["counts"]["matched_interfaces"] == 1
    assert not bundle["collection_completeness"]["backup/native-evidence"]["complete"]
    reporter = CheckPointSourceReporter()
    analysis = reporter.analyze_source(source.source_text)
    gateway = analysis.config.gateways[0]
    assert gateway.interfaces[0].backup_native_interface_evidence["attributes"]["vlan_id"] == 10
    assert gateway.interfaces[0].backup_mtu is None


@pytest.mark.parametrize("chunk_size", [1, 2, 7, 15, 64, 65536])
def test_structural_scan_ignores_indentation_and_quoted_delimiters(chunk_size):
    data = _native().replace(b":network_objects (", b":network_objects\n(")
    data = data.replace(b":password (synthetic-private-password)",
                        b':comments ("quoted ( ) :network_objects ( \\" quote \n continued")')
    data = b"\n".join(line.lstrip() for line in data.splitlines())
    scanner = NativeInterfaceScanner(100)
    for start in range(0, len(data), chunk_size):
        scanner.consume_bytes(data[start:start + chunk_size])
    scanner.finish()
    assert scanner.rows[(DOMAIN, DEVICE, "eth0.10")]["attributes"]["mtu"] == 1500
    assert scanner.counts["scoped_gateway_definitions"] == 1
    assert scanner.counts["network_object_sections"] == 1


def test_balanced_oversized_record_isolated_from_other_objects():
    oversized = b' : (oversized :comments ("' + b"x" * (300 * 1024) + b'"))\n'
    data = _native().replace(b" :network_objects (\n", b" :network_objects (\n" + oversized)
    scanner = NativeInterfaceScanner(100)
    for start in range(0, len(data), 4096):
        scanner.consume_bytes(data[start:start + 4096])
    scanner.finish()
    assert scanner.rows[(DOMAIN, DEVICE, "eth0.10")]["attributes"]["vlan_id"] == 10
    assert scanner.skips["interface-object-size-limit"] == 1


def test_interface_wrapper_and_rejection_diagnostics():
    data = _native().replace(b"   :interfaces (\n", b"   :interfaces (\n    :interface (\n")
    data = data.replace(b"\n   )\n  )\n )\n :services", b"\n    )\n   )\n  )\n )\n :services")
    rows = _scan(data)
    assert rows[(DOMAIN, DEVICE, "eth0.10")]["attributes"]["mtu"] == 1500
    scanner = NativeInterfaceScanner(100)
    scanner.consume_bytes(_native().replace(b':ngmdomain ("{' + DOMAIN.encode() + b'}")', b':ngmdomain ()'))
    scanner.finish()
    assert scanner.rows == {}
    assert scanner.counts["gateway_candidate_records"] == 1
    assert scanner.skips["gateway-admin-domain-missing"] == 1


def test_nested_nonroot_network_section_not_used():
    data = b"( :other " + _native() + b")"
    scanner = NativeInterfaceScanner(100)
    scanner.consume_bytes(data)
    scanner.finish()
    assert scanner.rows == {}
    assert scanner.counts["network_object_sections"] == 0
