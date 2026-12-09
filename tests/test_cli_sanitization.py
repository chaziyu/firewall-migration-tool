import hashlib
from types import SimpleNamespace

from click.testing import CliRunner

import fwmigrate.main as migration_cli


def test_forward_migration_sanitizes_source_and_target_before_analysis(tmp_path, monkeypatch):
    source_path = tmp_path / "source.conf"
    source_path.write_text(
        'config user local\n    edit admin\n        set passwd "source-secret"\n    next\nend\n',
        encoding="utf-8",
    )
    target_path = tmp_path / "target.xml"
    target_path.write_text("<config><password>target-secret</password></config>", encoding="utf-8")

    analyzed = {}

    class Reporter:
        def analyze_source(self, text):
            analyzed[len(analyzed)] = text
            return SimpleNamespace(extracted=SimpleNamespace(config=object(), source_objects=()), derived=object())

    reporter = Reporter()
    monkeypatch.setattr(migration_cli.source_reporters, "get", lambda vendor: reporter)
    monkeypatch.setattr(migration_cli, "target_devices", lambda _target: [])
    captured = {}

    class StopAfterPlanning(Exception):
        pass

    def stop_after_planning(*args, **kwargs):
        captured.update(kwargs)
        raise StopAfterPlanning

    monkeypatch.setattr(migration_cli, "run_migration_pipeline", stop_after_planning)
    result = CliRunner().invoke(migration_cli.cli, [
        "migrate", "--input", str(source_path), "--output", str(tmp_path / "out"),
        "--source-vendor", "fortigate", "--target-vendor", "palo_alto",
        "--target-config", str(target_path),
    ])

    assert isinstance(result.exception, StopAfterPlanning)
    source_text, target_text = analyzed.values()
    assert "source-secret" not in source_text
    assert "target-secret" not in target_text
    assert captured["target_evidence"]["config_digest"] == hashlib.sha256(
        target_text.encode("utf-8") + b"\0palo_alto"
    ).hexdigest()
