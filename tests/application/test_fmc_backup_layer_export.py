from contextlib import contextmanager
import csv
from uuid import UUID

import pytest

from fwmigrate.application.source.cisco_ftd.fmc.backup import layer_export as exporter
from fwmigrate.vendors.cisco_ftd.fmc.backup.intrusion_rule_evidence import LAYER_STATE_HEADERS, layer_state_rows


def uid(n):
    return str(UUID(int=n))


def layer():
    return {"name": "Private layer", "rule_configs": {
        uid(1): {"uuid": uid(1), "state": 2, "noalert": 0, "state_source_id": uid(9)},
        uid(2): {"uuid": uid(3), "state": 1},
        uid(4): {"uuid": uid(4), "state": True},
        uid(5): {"uuid": uid(5), "state": 1, "layer_status": "unknown"},
    }}


def test_layer_rows_account_for_unverified_shapes():
    counts = {}
    rows = list(layer_state_rows([
        ("objects", UUID(int=10).hex, "IntrusionLayer", layer()),
        ("objects", uid(11), "IntrusionLayer", None),
        ("objects", None, "IntrusionLayer", {}),
    ], "1", "2", counts))
    assert rows == [
        ("1", "2", uid(10), None, uid(1), 2, None, 0, uid(9)),
        ("1", "2", uid(10), None, uid(5), 1, None, None, None),
    ]
    assert counts == {"layer_records": 3, "invalid_payloads": 1, "unidentified_layers": 1,
                      "observed_rule_entries": 4, "unverified_rule_entries": 2,
                      "unverified_optional_fields": 1, "exported_rule_rows": 2}


def test_export_creates_csv_and_never_overwrites(tmp_path, monkeypatch):
    @contextmanager
    def database(*args):
        yield (object(),)

    monkeypatch.setattr(exporter, "selected_deployment_database", database)
    monkeypatch.setattr(exporter, "deployment_records",
                        lambda *args, **kwargs: [("objects", uid(10), "IntrusionLayer", layer())])
    output = tmp_path / "states.csv"
    result = exporter.export_layer_states("backup", None, "1", "2", output)
    assert result["accounting"]["exported_rule_rows"] == 2
    with output.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert tuple(rows[0]) == LAYER_STATE_HEADERS
    assert rows[1][2] == uid(10)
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
