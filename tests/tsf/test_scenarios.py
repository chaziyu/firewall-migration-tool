from types import SimpleNamespace

import pytest

from fwmigrate.application.errors import ValidationError
from fwmigrate.application.tsf.investigation import investigate_log_scenario


def table(columns, rows):
    def line(values):
        return "".join(f"{value:<{width}}" for value, (_, width) in zip(values, columns)).rstrip()
    return "\n".join([line([name for name, _ in columns]), *(line(row) for row in rows)]) + "\n"


def index_for(root, files):
    entries = {}
    for name, contents in files.items():
        path = root / name
        path.write_text(contents, encoding="utf-8")
        entries[name] = SimpleNamespace(name=name, rel_path=name, abs_path=path, is_text=True)
    return SimpleNamespace(session_id="one", session_root=root, file_index=entries)


def test_globalprotect_keeps_ambiguous_users_gateways_and_source_ranges(tmp_path):
    cols = [("Time", 20), ("Portal/Gateway", 20), ("Status", 12), ("Event", 20), ("Region", 12),
            ("Source", 10), ("User", 14), ("Gateway", 14), ("Session ID", 14)]
    stamp = "2026/12/04 12:00:00"
    rows = [[stamp, "portal", "failure", "login", "region", "source", user, gateway, sid]
            for user, gateway, sid in [("alice", "gw1", "s1"), ("bob", "gw1", "s1"),
                                       ("alice", "gw2", "s1"), ("alice", "gw1", "s1"),
                                       ("alice", "gw1", "")]]
    text = table(cols, rows)
    text += " " * 24 + "password=synthetic\n"
    idx = index_for(tmp_path, {"show_log_globalprotect.txt": text})
    result = investigate_log_scenario(idx, kind="globalprotect")
    assert len(result["observations"]) == 5
    assert len(result["groups"]) == 1
    assert len(result["groups"][0]["references"]) == 2
    assert result["failures"] == [{"event": "login", "count": 5}]
    assert result["failure_gateways"] == [{"gateway": "gw1", "count": 4}, {"gateway": "gw2", "count": 1}]
    assert result["observations"][-1]["EndLine"] > result["observations"][-1]["Line"]
    assert "synthetic" not in str(result)
    filtered = investigate_log_scenario(idx, kind="globalprotect", filters={"user": "bob", "gateway": "gw1"})
    assert len(filtered["observations"]) == 1


def test_unknown_time_is_separate_from_preceding_changes(tmp_path):
    cols = [("Time", 20), ("Host", 16), ("Command", 16), ("Admin", 16), ("Client", 10), ("Result", 12)]
    text = table(cols, [["2026/99/04 12:00:00", "fw", "set", "operator", "CLI", "Submitted"]])
    idx = index_for(tmp_path, {"show_log_config.txt": text})
    result = investigate_log_scenario(idx, kind="config", end="2026-12-04T12:00")
    assert result["observations"] == []
    assert len(result["uncertain"]) == 1


def test_misaligned_config_columns_do_not_create_fields(tmp_path):
    cols = [("Time", 20), ("Host", 8), ("Command", 10), ("Admin", 12), ("Client", 10), ("Result", 12)]
    text = table(cols, []) + "2026/12/04 12:00:00  hostlongcommandvalue\n"
    idx = index_for(tmp_path, {"show_log_config.txt": text})
    result = investigate_log_scenario(idx, kind="config")
    assert len(result["observations"]) == 1
    assert not any(result["observations"][0]["fields"].values())


def test_config_redacts_arguments_and_reports_unsupported_and_invalid(tmp_path):
    cols = [("Time", 20), ("Host", 16), ("Command", 35), ("Admin", 16), ("Client", 10), ("Result", 12),
            ("Configuration Path", 24)]
    text = table(cols, [["2026/12/04 12:00:00", "fw", "set password synthetic", "operator", "CLI", "success", "/vsys/test"]])
    idx = index_for(tmp_path, {"show_log_config.txt": text})
    result = investigate_log_scenario(idx, kind="config", filters={"admin": "operator"}, end="2026-12-04T12:00")
    assert result["observations"][0]["fields"]["command"] == "set"
    assert result["observations"][0]["fields"]["path"] == "/vsys/test"
    assert "synthetic" not in str(result)
    with pytest.raises(ValidationError):
        investigate_log_scenario(idx, kind=["config"])
    with pytest.raises(ValidationError):
        investigate_log_scenario(idx, kind="config", filters={"password": "x"})
    with pytest.raises(ValidationError):
        investigate_log_scenario(idx, kind="config", filters=[])
    (tmp_path / "show_log_config.txt").write_text("unsupported\n", encoding="utf-8")
    assert investigate_log_scenario(idx, kind="config")["coverage"][0]["status"] == "Unsupported"


def test_config_preserves_safe_operation_labels_without_arguments(tmp_path):
    cols = [("Time", 20), ("Host", 16), ("Command", 24), ("Admin", 16), ("Client", 10), ("Result", 12)]
    stamp = "2026/12/04 12:00:00"
    text = table(cols, [[stamp, "fw", command, "operator", "CLI", "Failed"]
                        for command in ("set secret-value", "request secret-value", "unverified secret-value")])
    result = investigate_log_scenario(index_for(tmp_path, {"show_log_config.txt": text}), kind="config")
    fields = [row["fields"] for row in result["observations"]]
    assert [field["command"] for field in fields] == ["set", "request", "Unsupported operation"]
    assert [field["operation_status"] for field in fields] == ["Supported", "Unsupported", "Unsupported"]
    assert "secret-value" not in str(result)


def test_related_globalprotect_observations_are_unconfirmed(tmp_path):
    cols = [("Time", 20), ("Portal/Gateway", 24), ("Status", 12), ("Event", 20),
            ("Region", 12), ("Source User", 20)]
    text = table(cols, [
        ["2026/12/04 12:00:00", "endpoint", "failed", "login", "region", "operator"],
        ["2026/12/04 12:01:00", "endpoint", "success", "login", "region", "operator"],
        ["2026/12/04 12:02:00", "endpoint", "success", "login", "region", "other"],
    ])
    result = investigate_log_scenario(index_for(tmp_path, {"show_log_globalprotect.txt": text}), kind="globalprotect")
    assert result["groups"] == []
    assert len(result["related"]) == 1
    assert result["related"][0]["basis"] == ["user", "gateway"]
    assert result["failures"] == [{"event": "login", "count": 1}]
