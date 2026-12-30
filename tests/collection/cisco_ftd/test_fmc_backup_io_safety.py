"""Runtime safety for backup reference input and CSV output."""

from contextlib import contextmanager
import json
from uuid import UUID

import pytest

from fwmigrate.application.source.cisco_ftd.fmc.backup import layer_export as exporter
from fwmigrate.application.source.cisco_ftd.fmc.backup.reference import compare_backup_reference, load_reference_bundle
from fwmigrate.collection.contracts import CollectionError
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.rest.adapter import CiscoFMCBundleParser, FMC_BUNDLE_FORMAT


def uid(n):
    return str(UUID(int=n))


def layer():
    return {"name": "Private layer", "rule_configs": {
        uid(1): {"uuid": uid(1), "state": 2, "noalert": 0, "state_source_id": uid(9)},
        uid(2): {"uuid": uid(3), "state": 1},
        uid(4): {"uuid": uid(4), "state": True},
        uid(5): {"uuid": uid(5), "state": 1, "layer_status": "unknown"},
    }}


def test_export_creates_csv_and_never_overwrites(tmp_path, monkeypatch):
    @contextmanager
    def database(*args):
        yield (object(),)

    monkeypatch.setattr(exporter, "selected_deployment_database", database)
    monkeypatch.setattr(exporter, "deployment_records",
                        lambda *args, **kwargs: [("objects", uid(10), "IntrusionLayer", layer())])
    output = tmp_path / "states.csv"
    exporter.export_layer_states("backup", None, "1", "2", output)
    assert output.stat().st_size > 0
    assert "Private layer" not in output.read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        exporter.export_layer_states("backup", None, "1", "2", output)


def test_export_removes_incomplete_file(tmp_path, monkeypatch):
    @contextmanager
    def database(*args):
        yield (object(),)

    def broken_rows(*args, **kwargs):
        yield ("objects", uid(10), "IntrusionLayer", layer())
        raise RuntimeError("interrupted")

    monkeypatch.setattr(exporter, "selected_deployment_database", database)
    monkeypatch.setattr(exporter, "deployment_records", broken_rows)
    output = tmp_path / "states.csv"
    with pytest.raises(RuntimeError):
        exporter.export_layer_states("backup", None, "1", "2", output)
    assert not output.exists()


POLICY = "11111111-1111-4111-8111-111111111111"
RULE = "22222222-2222-4222-8222-222222222222"
OBJECT = "33333333-3333-4333-8333-333333333333"
DOMAIN = "55555555-5555-4555-8555-555555555555"


def archived():
    return map_deployment([
        ("objects", RULE, "FirewallRule", {
            "name": "Private rule", "action": "ALLOW", "disabled": False,
            "sourceNetworks": {"objects": [OBJECT], "literals": []},
            "destNetworks": {"objects": [], "literals": []},
        }),
        ("policies", POLICY, "FirewallPolicy", {"name": "Private policy", "ruleSets": [{"rules": [RULE]}]}),
    ], "1", "2")


def bundle():
    return {
        "format": FMC_BUNDLE_FORMAT, "domain": {"id": DOMAIN},
        "access_policies": [{"id": POLICY, "name": "Private policy", "rules": [{
            "id": RULE, "name": "Private rule", "action": "allow", "enabled": True,
            "sourceNetworks": {"objects": [{"id": OBJECT}], "literals": []},
            "destinationNetworks": {"objects": [], "literals": []},
        }]}],
    }


def parsed(payload):
    return CiscoFMCBundleParser("", payload=payload).parse_source()


def test_compare_explicit_fields_without_disclosing_values():
    result = compare_backup_reference(archived(), parsed(bundle()))
    assert all(value not in json.dumps(result) for value in (POLICY, RULE, OBJECT, "Private rule"))


def test_reference_loader_rejects_invalid_and_oversized(tmp_path, monkeypatch):
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle()), encoding="utf-8")
    assert load_reference_bundle(path).access_control_policies[0].source_id == POLICY
    monkeypatch.setattr("fwmigrate.application.source.cisco_ftd.fmc.backup.reference._MAX_BUNDLE_BYTES", 8)
    with pytest.raises(CollectionError, match="oversized"):
        load_reference_bundle(path)
    path.write_text("{", encoding="utf-8")
    with pytest.raises(CollectionError):
        load_reference_bundle(path)
