from types import SimpleNamespace
from pathlib import Path
from runpy import run_path

import pytest

from fwmigrate.application.migration import MigrationApplicationService
from fwmigrate.application.source import RequestSource, SourceApplicationService
from fwmigrate.collection import CollectionStatus
from fwmigrate.conversion.builtin import (
    register_builtin_migration_planners,
    register_builtin_migration_workflows,
)
from fwmigrate.conversion.workflow_registry import migration_workflows
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters


def test_migration_service_builds_review_state_without_flask():
    source = RequestSource(
        "fortigate",
        "source-digest",
        SimpleNamespace(extracted=SimpleNamespace(config="config"), derived="derived"),
    )
    target = SimpleNamespace(
        metadata={"config_digest": "target-digest"},
        analysis="target-analysis",
        selected_device="device-1",
        devices=("device-1", "device-2"),
    )
    observed = {}

    def build_review(*args, **kwargs):
        observed["args"] = args
        observed["kwargs"] = kwargs
        return {"decisions": []}

    result = MigrationApplicationService(build_review).build_review_state(
        source,
        {"decision_document": {"decisions": []}, "reference_role": "DESTINATION"},
        target_context=target,
        apply_deterministic=True,
    )

    assert result["analysis"] is source.analysis
    assert result["target_context"] is target
    assert result["decisions"] == []
    assert observed["args"] == ("config", "derived", "source-digest")
    assert observed["kwargs"] == {
        "previous_document": {"decisions": []},
        "target": "target-analysis",
        "target_device": "device-1",
        "target_metadata": target.metadata,
        "target_device_count": 2,
        "apply_deterministic": True,
        "include_configuration": False,
    }


def test_migration_service_keeps_template_evidence_unassigned():
    source = RequestSource(
        "fortigate",
        "source-digest",
        SimpleNamespace(extracted=SimpleNamespace(config="config"), derived="derived"),
    )
    target = SimpleNamespace(metadata={"config_digest": "template"}, analysis="target", selected_device="device", devices=("device",))
    observed = {}
    service = MigrationApplicationService(lambda *args, **kwargs: observed.update(kwargs) or {})

    service.build_review_state(source, {"reference_role": "TEMPLATE"}, target_context=target)

    assert observed["target"] is None
    assert observed["target_device"] is None
    assert observed["target_metadata"] is None


def test_migration_service_rejects_incomplete_collections_before_building_review():
    source = RequestSource(
        "fortigate",
        "source-digest",
        SimpleNamespace(extracted=SimpleNamespace(config="config"), derived="derived"),
        collection_status=CollectionStatus.PARTIAL,
    )
    service = MigrationApplicationService(lambda *_args, **_kwargs: pytest.fail("review builder must not run"))

    with pytest.raises(ValueError, match="complete live collection"):
        service.build_review_state(source, {})


def test_pair_application_boundary_loads_review_services_for_every_registered_pair():
    register_builtin_migration_planners()
    register_builtin_migration_workflows()
    pairs = migration_workflows.list()

    assert len(pairs) == 14
    for pair in pairs:
        application = MigrationApplicationService._pair_application(pair.pair_id)
        assert callable(getattr(application, "build_review", None)
                        or getattr(application, "build_review_state", None)), pair.pair_id


def test_shared_migration_service_builds_review_for_all_registered_pairs():
    register_builtin_source_reporters()
    root = Path(__file__).resolve().parents[1]
    source_texts = {
        "fortigate": (root / "fixtures" / "fortigate" / "p0_migration_critical.conf").read_text(encoding="utf-8"),
        "palo_alto": (root / "fixtures" / "palo_alto" / "integrated_firewall.xml").read_text(encoding="utf-8"),
        "cisco_asa": run_path(str(root / "web" / "test_cisco_asa_collection_transport.py"))["SINGLE_CONFIG"],
        "checkpoint": run_path(str(root / "web" / "test_web_checkpoint_to_palo_alto.py"))["_cp_source_text"](),
    }
    sources = {
        vendor: SourceApplicationService().analyze_text(vendor, text, source_name="migration.conf")
        for vendor, text in source_texts.items()
    }
    pairs = migration_workflows.list()

    assert len(pairs) == 14
    migration_service = MigrationApplicationService()
    for pair in pairs:
        review = migration_service.prepare_pair(pair.pair_id, sources[pair.source_vendor], {})
        assert review["success"] is True, pair.pair_id
        assert review["source_digest"] == sources[pair.source_vendor].source_digest, pair.pair_id
        if pair.pair_id not in {"cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"}:
            document = migration_service.export_pair_decisions(pair.pair_id, sources[pair.source_vendor], {})
            imported = migration_service.import_pair_decisions(pair.pair_id, sources[pair.source_vendor], document)
            assert imported is not None, pair.pair_id


def test_pair_application_boundary_rejects_mismatched_source_before_review():
    source = RequestSource(
        "palo_alto",
        "source-digest",
        SimpleNamespace(extracted=SimpleNamespace(config="config"), derived="derived"),
    )

    with pytest.raises(ValueError, match="Source vendor does not match"):
        MigrationApplicationService().prepare_pair("fortigate_to_checkpoint", source)


def test_srx_proposals_refuse_existing_target_evidence():
    source = RequestSource(
        "fortigate",
        "source-digest",
        SimpleNamespace(extracted=SimpleNamespace(config="config"), derived="derived"),
    )

    with pytest.raises(ValueError, match="cannot assume an existing target"):
        MigrationApplicationService().propose_pair(
            "fortigate_to_juniper_srx", source, {}, target_context=object(),
        )


def test_pair_artifact_preview_and_bundle_reuse_verified_bytes(monkeypatch):
    artifact = {
        "source_digest": "digest-1",
        "files": {
            "migration.conf": {"content": "set system host-name fw\n", "sha256": "abc", "byte_count": 25},
        },
        "report": {"plan_status": "READY"},
    }

    class PairApplication:
        @staticmethod
        def verify_export_artifact(value):
            assert value is artifact
            return value

    class Reporter:
        @staticmethod
        def export_excel(analysis, output, *, source_name=None):
            assert analysis == "analysis"
            assert source_name == "source.conf"
            output.write(b"xlsx")

    monkeypatch.setattr(
        MigrationApplicationService,
        "_pair_application",
        staticmethod(lambda _pair: PairApplication),
    )
    source = RequestSource("fortigate", "digest-1", "analysis", source_name="source.conf")
    service = MigrationApplicationService(reporter_registry={"fortigate": Reporter()})

    preview = service.preview_pair_artifact("fortigate_to_checkpoint", artifact)
    files = service.build_pair_export_files(
        "fortigate_to_checkpoint", source, action="bundle", artifact=artifact
    )

    assert preview["files"]["migration.conf"]["text"] == "set system host-name fw\n"
    assert preview["report"] == {"plan_status": "READY"}
    assert files == {"migration.conf": b"set system host-name fw\n", "source_inventory.xlsx": b"xlsx"}


def test_pair_artifact_bundle_rejects_source_mismatch(monkeypatch):
    artifact = {"source_digest": "another-digest", "files": {}}

    class PairApplication:
        @staticmethod
        def verify_export_artifact(value):
            return value

    monkeypatch.setattr(
        MigrationApplicationService,
        "_pair_application",
        staticmethod(lambda _pair: PairApplication),
    )
    source = RequestSource("fortigate", "digest-1", "analysis")

    with pytest.raises(ValueError, match="differs from the approved artifact"):
        MigrationApplicationService().build_pair_export_files(
            "fortigate_to_checkpoint", source, action="bundle", artifact=artifact
        )
