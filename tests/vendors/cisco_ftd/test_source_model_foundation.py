"""Compatibility and identity tests for the typed Cisco FTD source model."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest
from pydantic import ValidationError

from fwmigrate.vendors.cisco_ftd.model import (
    CiscoFTDArchivedDeviceEvidence,
    CiscoFTDDeviceIdentityEvidence,
    CiscoFTDConfig,
    CiscoFTDNetworkAddress,
    CiscoFTDSourceIdentity,
    CiscoFTDSourceProvenance,
    CiscoFTDSourceScope,
    CiscoFTDSourceRecord,
)
from fwmigrate.vendors.cisco_ftd.model.evidence.provenance import source_provenance_attributes
from scripts.benchmarks.cisco_ftd_model_baseline import (
    _comparable_semantics, _legacy_semantic_config, _native_config_semantics,
)
from fwmigrate.vendors.cisco_ftd.web_report.shared import without_internal_source_provenance


def _address(
    *,
    plane: str = "fmc-backup-vms",
    revision: str = "0007",
    parent_keys: tuple[str, ...] = ("policy-1",),
    occurrence: int = 0,
    name: str | None = None,
    source_id: str = "42",
) -> CiscoFTDNetworkAddress:
    return CiscoFTDNetworkAddress(
        name=name,
        source_id=source_id,
        source_plane=plane,
        source_context="archive:primary",
        device_id="device-9",
        source_attributes={
            "source_ownership": "device",
            "archive_id": "archive-3",
            "revision": revision,
            "source_path": "objects.networkAddresses",
            "table_or_resource_kind": "network-address",
            "archive_member": "data/network-addresses.json",
            "record_position": 12,
            "parent_keys": parent_keys,
            "occurrence": occurrence,
        },
    )


def test_scope_is_validated_frozen_and_hashable() -> None:
    global_scope = CiscoFTDSourceScope(ownership="global")
    domain_scope = CiscoFTDSourceScope(ownership="domain", domain_id="domain-1")
    device_scope = CiscoFTDSourceScope(ownership="device", device_id="device-1")
    unknown_scope = CiscoFTDSourceScope()

    assert len({global_scope, domain_scope, device_scope, unknown_scope}) == 4
    with pytest.raises(ValidationError):
        CiscoFTDSourceScope(ownership="domain")
    with pytest.raises(ValidationError):
        CiscoFTDSourceScope(ownership="device")
    with pytest.raises(ValidationError):
        CiscoFTDSourceScope(ownership="global", domain_id="domain-1")
    with pytest.raises(ValidationError):
        global_scope.ownership = "unknown"  # type: ignore[misc]


def test_scope_preserves_archive_context_and_revision_text() -> None:
    archive_wide = CiscoFTDSourceScope(
        archive_id="archive-3",
        source_context="fmc-backup",
    )
    selected_revision = CiscoFTDSourceScope(
        ownership="device",
        device_id="device-9",
        archive_id="archive-3",
        revision="0007",
        source_context="archive:primary",
    )

    assert archive_wide.revision is None
    assert selected_revision.revision == "0007"
    assert selected_revision.source_context == "archive:primary"


def test_unknown_scope_does_not_become_global() -> None:
    record = CiscoFTDSourceRecord(source_plane="ftd-cli")

    assert record.source_scope.ownership == "unknown"
    assert record.source_identity is None


def test_identity_keeps_plane_revision_and_parent_namespaces_distinct() -> None:
    vms = _address()
    deployment = _address(plane="fmc-backup", revision="0007")
    later_revision = _address(revision="0008")
    other_parent = _address(parent_keys=("policy-2",))

    identities = [
        vms.source_identity,
        deployment.source_identity,
        later_revision.source_identity,
        other_parent.source_identity,
    ]
    assert all(identity is not None for identity in identities)
    assert len(set(identities)) == 4
    assert vms.source_identity is not None
    assert vms.source_identity.native_id == "42"
    assert vms.source_identity.scope.device_id == "device-9"
    assert vms.source_identity.parent_keys == ("policy-1",)
    assert vms.source_identity.occurrence == 0


def test_duplicate_candidates_keep_occurrence_and_unnamed_identity() -> None:
    first = _address(occurrence=0, name=None)
    second = _address(occurrence=1, name=None)

    assert first.name is None
    assert first.source_identity is not None
    assert first.source_identity.object_name is None
    assert first.source_identity != second.source_identity
    assert first.source_identity.occurrence == 0
    assert second.source_identity is not None
    assert second.source_identity.occurrence == 1


def test_device_scope_does_not_require_domain_evidence() -> None:
    record = CiscoFTDSourceRecord(
        source_plane="fmc-backup-vms",
        device_id="device-9",
        source_attributes={"source_ownership": "device"},
    )

    assert record.source_scope.ownership == "device"
    assert record.source_scope.device_id == "device-9"
    assert record.source_scope.domain_id is None


def test_partial_invalid_legacy_scope_is_preserved_as_unknown() -> None:
    record = CiscoFTDSourceRecord(
        source_plane="fmc-backup",
        source_attributes={"source_ownership": "domain", "domain_id": None},
    )

    assert record.source_scope.ownership == "unknown"
    assert record.source_scope.domain_id is None


def test_record_position_is_used_when_occurrence_is_unavailable() -> None:
    record = _address(occurrence=0)
    attributes = dict(record.source_attributes)
    attributes.pop("occurrence")
    record = record.model_copy(update={"source_attributes": attributes})

    assert record.source_provenance is not None
    assert record.source_provenance.occurrence is None
    assert record.source_identity is not None
    assert record.source_identity.occurrence == 12


def test_provenance_rejects_unsafe_absolute_or_traversal_locators() -> None:
    with pytest.raises(ValidationError):
        CiscoFTDSourceProvenance(source_plane="fmc-backup", source_path="/tmp/private.json")
    with pytest.raises(ValidationError):
        CiscoFTDSourceProvenance(source_plane="fmc-backup", source_path="../private.json")
    with pytest.raises(ValidationError):
        CiscoFTDSourceProvenance(
            source_plane="fmc-backup",
            source_path="https://user:password@example.invalid/private.json",
        )
    with pytest.raises(ValidationError):
        CiscoFTDSourceProvenance(
            source_plane="fmc-backup",
            source_path="objects.networkAddresses",
            archive_member="data/../private.json",
        )


def test_existing_record_constructor_and_serialized_fields_are_unchanged() -> None:
    record = CiscoFTDNetworkAddress(
        name="inside-net",
        source_id="native-1",
        source_plane="fmc-rest-bundle",
        source_context="domain:domain-1",
        domain_id="domain-1",
        device_id=None,
        explicit_fields=["name", "value"],
        source_attributes={"value": "10.0.0.0/24"},
        raw_extra={"providerExtension": True},
        value="10.0.0.0/24",
    )
    expected_base_fields = {
        "name",
        "source_id",
        "source_plane",
        "source_context",
        "domain_id",
        "device_id",
        "explicit_fields",
        "source_attributes",
        "raw_extra",
    }

    assert expected_base_fields == set(CiscoFTDSourceRecord.model_fields)
    assert set(CiscoFTDNetworkAddress.model_fields) == set(record.model_dump())
    assert record.explicit_fields == ["name", "value"]
    assert record.source_attributes == {"value": "10.0.0.0/24"}


def test_explicit_null_and_missing_fields_remain_distinguishable() -> None:
    explicit_null = CiscoFTDSourceRecord(
        source_plane="ftd-cli",
        source_context=None,
        source_attributes={"reported_value": None},
    )
    missing = CiscoFTDSourceRecord(source_plane="ftd-cli")

    assert "source_context" in explicit_null.model_fields_set
    assert "source_context" not in missing.model_fields_set
    assert explicit_null.model_dump(exclude_unset=True)["source_context"] is None
    assert "source_context" not in missing.model_dump(exclude_unset=True)
    assert explicit_null.source_attributes == {"reported_value": None}


def test_defaults_are_independent_for_records_and_configs() -> None:
    first_record = CiscoFTDSourceRecord(source_plane="ftd-cli")
    second_record = CiscoFTDSourceRecord(source_plane="ftd-cli")
    first_config = CiscoFTDConfig()
    second_config = CiscoFTDConfig()

    first_record.explicit_fields.append("name")
    first_record.source_attributes["marker"] = True
    first_config.network_addresses.append(_address())

    assert second_record.explicit_fields == []
    assert second_record.source_attributes == {}
    assert second_config.network_addresses == []


def test_revision_and_manager_link_evidence_round_trip_unknown_fields() -> None:
    revision_payload = {
        "status": "ARCHIVED_CANDIDATE",
        "scope": "REVISION_POLICY_DB",
        "links": [{"device_uuid": "device-1", "policy_uuid": "policy-1", "vendor_note": "kept"}],
        "maps": {"DEVICE_POLICY_MAP": {
            "status": "UNVERIFIED", "matched_edges": [], "vendor_counter": 7,
        }},
        "vendor_revision_note": {"source": "test"},
    }
    manager_payload = {
        "scope": "MANAGER_BACKUP_UNVERIFIED_FOR_REVISION",
        "references": [{"table": "domain_control_info", "domain_uuid": "domain-1",
                        "matched_domain_fields": ["domain_uuid"], "vendor_note": "kept"}],
        "vendor_manager_note": True,
    }
    config = CiscoFTDConfig()
    revision = config.set_revision_link_evidence(revision_payload)
    manager = config.set_manager_link_evidence(manager_payload)
    reloaded = CiscoFTDConfig.model_validate(config.model_dump(mode="python"))

    assert revision.maps["DEVICE_POLICY_MAP"].status == "UNVERIFIED"
    assert revision.links[0].vendor_note == "kept"
    assert manager.references[0].vendor_note == "kept"
    assert reloaded.revision_link_evidence is not None
    assert reloaded.revision_link_evidence.model_dump(mode="python", exclude_unset=True) == revision_payload
    assert reloaded.manager_link_evidence is not None
    assert reloaded.manager_link_evidence.model_dump(mode="python", exclude_unset=True) == manager_payload


def test_coverage_and_accounting_round_trip_unknown_fields() -> None:
    config = CiscoFTDConfig()
    config.set_source_coverage({
        "objects": {"status": "PARTIAL", "reason": "archived", "vendor_flag": 3},
        "vendor_coverage_state": "unclassified",
    })
    config.set_coverage_area("vpn", {"status": "UNAVAILABLE", "vendor_note": "kept"})
    config.set_field_accounting([{
        "name": "FirewallRule.sourceNetworks", "status": "Partial", "count": 2,
        "verification": "Pending", "source_plane": "fmc-backup", "target": "source_networks",
        "vendor_flag": True,
    }])
    config.set_field_shapes({"FirewallRule.sourceNetworks": {"populated": 2, "vendor_shape": 1}})
    config.set_record_accounting({"FirewallRule": {
        "discovered": 2, "mapped": 1, "rejected": 0, "unsupported": 1,
        "reasons": {"other": 1}, "vendor_counter": 9,
    }})
    config.set_deployment_accounting({"objects": {
        "rows": 2, "candidate_rows": 2, "invalid_candidate_rows": 0,
        "binary_uuid_encoding": "UNVERIFIED", "type_counts": {"FirewallRule": 2},
        "vendor_table_note": "kept",
    }})
    reloaded = CiscoFTDConfig.model_validate(config.model_dump(mode="python"))

    assert reloaded.source_coverage.root["objects"].vendor_flag == 3
    assert reloaded.source_coverage.root["vendor_coverage_state"] == "unclassified"
    assert reloaded.source_coverage.root["vpn"].vendor_note == "kept"
    assert reloaded.field_accounting[0].vendor_flag is True
    assert reloaded.field_shapes.root["FirewallRule.sourceNetworks"]["vendor_shape"] == 1
    assert reloaded.record_accounting.root["FirewallRule"].vendor_counter == 9
    assert reloaded.deployment_accounting.root["objects"].vendor_table_note == "kept"
    assert reloaded.source_metadata["coverage"]["objects"] == {
        "status": "PARTIAL", "reason": "archived", "vendor_flag": 3,
    }


def test_identity_is_frozen_and_hashable() -> None:
    record = _address()
    identity = record.source_identity
    assert identity is not None
    assert len({identity, identity}) == 1
    with pytest.raises(FrozenInstanceError):
        identity.native_id = "other"  # type: ignore[misc]


def test_identity_reconstructs_from_model_dump_copy_and_config_round_trip() -> None:
    record = _address()
    identity = record.source_identity
    assert identity is not None

    reloaded_record = CiscoFTDNetworkAddress.model_validate(record.model_dump(mode="python"))
    copied_record = record.model_copy(deep=True)
    reloaded_config = CiscoFTDConfig.model_validate(
        CiscoFTDConfig(network_addresses=[record]).model_dump(mode="python")
    )

    assert reloaded_record.source_identity == identity
    assert copied_record.source_identity == identity
    assert reloaded_config.network_addresses[0].source_identity == identity


def test_namespaced_provenance_reconstructs_without_changing_record_fields() -> None:
    provenance = CiscoFTDSourceProvenance(
        source_plane="fmc-backup-vms",
        source_path="snapshot/reusableObjects",
        table_or_resource_kind="network-address",
        archive_member="snapshot.xml",
        record_position=7,
        parent_keys=("policy-1",),
        scope=CiscoFTDSourceScope(
            ownership="device",
            device_id="device-9",
            archive_id="archive-3",
            revision="0007",
            source_context="archive:primary",
        ),
    )
    record = CiscoFTDSourceRecord(
        name=None,
        source_id="22",
        source_plane="fmc-backup-vms",
        source_context="archive:primary",
        device_id="device-9",
        source_attributes=source_provenance_attributes(provenance),
    )

    assert record.source_provenance == provenance
    assert record.source_identity is not None
    assert record.source_identity.scope.revision == "0007"
    assert set(record.model_dump()) == set(CiscoFTDSourceRecord.model_fields)


def test_phase_a_semantic_projection_ignores_only_namespaced_provenance() -> None:
    value = {
        "objects": [{
            "source_attributes": {
                "legacy_field": "kept",
                "source_provenance": {"source_path": "objects.networkAddresses"},
                "nested": {"source_provenance": "ordinary source data"},
            },
            "unsupported_evidence": {"source_provenance": "preserved"},
        }],
    }

    assert _legacy_semantic_config(value) == {
        "objects": [{
            "source_attributes": {
                "legacy_field": "kept",
                "nested": {"source_provenance": "ordinary source data"},
            },
            "unsupported_evidence": {"source_provenance": "preserved"},
        }],
    }


def test_phase_a_semantic_projection_excludes_only_operation_disk_metrics() -> None:
    value = {
        "source_metadata": {"archive_id": "archive-1", "temporary_disk": {"bytes": 123}},
        "source_attributes": {"temporary_disk": "source-owned field"},
        "diagnostics": {"temporary_disk": "ordinary report field"},
    }

    assert _legacy_semantic_config(value) == {
        "source_metadata": {"archive_id": "archive-1"},
        "source_attributes": {"temporary_disk": "source-owned field"},
        "diagnostics": {"temporary_disk": "ordinary report field"},
    }


def test_native_baseline_projection_excludes_analysis_outputs_from_source_facts() -> None:
    value = {
        "source_metadata": {
            "archive_id": "archive-1",
            "completeness_dimensions": {"collection_completeness": "success"},
            "extraction_accounting": {"source_count": 4},
            "processing_seconds": {"analysis": 0.2},
            "temporary_disk": {"bytes": 123},
        },
    }

    assert _native_config_semantics(value) == {"source_metadata": {"archive_id": "archive-1"}}
    assert _legacy_semantic_config(value)["source_metadata"] == {
        "archive_id": "archive-1",
        "completeness_dimensions": {"collection_completeness": "success"},
        "extraction_accounting": {"source_count": 4},
        "processing_seconds": {"analysis": 0.2},
    }


def test_phase_a_comparison_keeps_public_accounting_but_excludes_native_analysis_outputs() -> None:
    value = {
        "config": {"source_metadata": {
            "archive_id": "archive-1",
            "completeness_dimensions": {"collection_completeness": "success"},
        }},
        "full_preview": {"source_metadata": {
            "archive_id": "archive-1",
            "completeness_dimensions": {"collection_completeness": "success"},
        }},
    }

    projected = _comparable_semantics(value)

    assert projected["config"]["source_metadata"] == {"archive_id": "archive-1"}
    assert projected["full_preview"]["source_metadata"]["completeness_dimensions"] == {
        "collection_completeness": "success"
    }


def test_public_report_projection_hides_internal_provenance_without_mutating_sources() -> None:
    attributes = {"source_provenance": {"source_path": "objects/networks"}, "legacy": "kept"}
    report = {"rows": [{"source_attributes": attributes}],
              "ordinary": {"source_provenance": "existing report field"}}

    projected = without_internal_source_provenance(report)

    assert projected["rows"][0]["source_attributes"] == {"legacy": "kept"}
    assert attributes["source_provenance"] == {"source_path": "objects/networks"}
    assert projected["ordinary"]["source_provenance"] == "existing report field"


def test_identity_constructor_uses_named_fields_and_rejects_empty_locator() -> None:
    identity = CiscoFTDSourceIdentity(
        scope=CiscoFTDSourceScope(),
        source_plane="fmc-backup-vms",
        source_path="objects.networkAddresses",
        native_id="42",
        object_name=None,
        parent_keys=("policy-1",),
        occurrence=0,
    )

    assert identity.source_plane == "fmc-backup-vms"
    assert identity.native_id == "42"
    with pytest.raises(ValueError):
        CiscoFTDSourceIdentity(
            scope=CiscoFTDSourceScope(),
            source_plane="fmc-backup-vms",
            source_path="",
            native_id="42",
            object_name=None,
        )


def test_device_evidence_uses_typed_views_and_keeps_legacy_metadata_shape() -> None:
    archived = {
        "device_uuid_candidate": "device-1",
        "identity_status": "CANDIDATE",
        "policy_device_uuids": ["device-1"],
        "interface_device_uuids": ["device-1"],
        "ha_records": [{"source_id": "ha-1", "primary_uuid": "device-1", "state": "ARCHIVED_UNVERIFIED"}],
        "domain_records": [{"source_id": "domain-1", "unknown_safe_extension": {"x": 1}}],
        "device_records": [{"device_uuid": "device-1", "policy_source_id": "policy-1"}],
        "interface_records": [{"source_id": "interface-1", "device_uuid": "device-1"}],
        "issues": {"incomplete_ha_record": 1},
        "future_extension": {"preserved": True},
    }
    identity = {
        "source": "SENSOR_UUID_CANDIDATE",
        "status": "CANDIDATE",
        "serial_number": None,
        "ha_configured": True,
        "ownership_crosswalk": [{
            "device_uuid": "device-1", "status": "POLICY_ONLY", "policy_ids": ["policy-1"],
            "revision_applicability_verified": False,
        }],
    }
    config = CiscoFTDConfig(source_metadata={
        "archived_device_evidence": archived,
        "device_identity_evidence": identity,
        "unrelated": {"keep": True},
    })

    assert isinstance(config.archived_device_evidence, CiscoFTDArchivedDeviceEvidence)
    assert config.archived_device_evidence.device_uuid_candidate == "device-1"
    assert config.archived_device_evidence.ha_records[0].primary_uuid == "device-1"
    assert config.archived_device_evidence.domain_records[0].model_extra == {
        "unknown_safe_extension": {"x": 1},
    }
    assert isinstance(config.device_identity_evidence, CiscoFTDDeviceIdentityEvidence)
    assert config.device_identity_evidence.ownership_crosswalk[0].policy_ids == ["policy-1"]
    assert config.model_dump(mode="python")["source_metadata"] == {
        "archived_device_evidence": archived,
        "device_identity_evidence": identity,
        "unrelated": {"keep": True},
    }

    round_trip = CiscoFTDConfig.model_validate(config.model_dump(mode="python"))
    assert round_trip.archived_device_evidence == config.archived_device_evidence
    assert round_trip.device_identity_evidence == config.device_identity_evidence


def test_device_evidence_setters_validate_before_legacy_projection() -> None:
    config = CiscoFTDConfig(source_metadata={"unrelated": "preserved"})

    config.set_archived_device_evidence({
        "device_uuid_candidate": "device-2",
        "identity_status": "CANDIDATE",
        "future_key": "kept",
    })
    config.set_device_identity_evidence({
        "source": "CLI_HOSTNAME_CANDIDATE",
        "status": "UNVERIFIED",
        "new_display_value": "edge-fw",
    })

    assert config.archived_device_evidence is not None
    assert config.archived_device_evidence.device_uuid_candidate == "device-2"
    assert config.archived_device_evidence.model_extra == {"future_key": "kept"}
    assert config.device_identity_evidence is not None
    assert config.device_identity_evidence.model_extra == {"new_display_value": "edge-fw"}
    assert config.source_metadata["unrelated"] == "preserved"


def test_standalone_cli_records_keep_relative_line_provenance() -> None:
    from fwmigrate.vendors.cisco_ftd.cli.parser import CiscoFTDParser

    config = CiscoFTDParser(
        "interface GigabitEthernet0/0\n nameif inside\nroute outside 0.0.0.0 0.0.0.0 192.0.2.1\n"
    ).parse_raw()
    interface = config.interfaces[0].source_attributes["source_provenance"]
    route = config.static_routes[0].source_attributes["source_provenance"]

    assert interface["source_plane"] == "ftd-cli"
    assert interface["source_path"] == "interfaces"
    assert interface["line_range"] == [1, 2]
    assert route["source_path"] == "routes"
    assert route["line_range"] == [3, 3]
