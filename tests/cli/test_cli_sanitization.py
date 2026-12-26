from types import SimpleNamespace

from click.testing import CliRunner

import fwmigrate.main as migration_cli


def test_forward_migration_sanitizes_source_before_offline_analysis(tmp_path, monkeypatch):
    source_path = tmp_path / "source.conf"
    source_path.write_text(
        'config user local\n    edit admin\n        set passwd "source-secret"\n    next\nend\n',
        encoding="utf-8",
    )
    analyzed = {}

    class Reporter:
        def analyze_source(self, text):
            analyzed[len(analyzed)] = text
            return SimpleNamespace(extracted=SimpleNamespace(config=object(), source_objects=()), derived=object())

    reporter = Reporter()
    monkeypatch.setattr(migration_cli.source_reporters, "get", lambda vendor: reporter)
    captured = {}

    class StopAfterPlanning(Exception):
        pass

    def stop_after_planning(*args, **kwargs):
        captured.update(kwargs)
        raise StopAfterPlanning

    from fwmigrate.conversion.fortigate_to_palo_alto.application import cli as fg_pa_cli

    monkeypatch.setattr(fg_pa_cli, "run_migration_pipeline", stop_after_planning)
    result = CliRunner().invoke(migration_cli.cli, [
        "migrate", "--input", str(source_path), "--output", str(tmp_path / "out"),
        "--source-vendor", "fortigate", "--target-vendor", "palo_alto",
    ])

    assert isinstance(result.exception, StopAfterPlanning)
    assert len(analyzed) == 1
    assert "source-secret" not in analyzed[0]
    assert captured["workflow_mode"] == "OFFLINE_EXPORT"
    assert "target" not in captured


def test_forward_cli_rejects_destination_upload(tmp_path, monkeypatch):
    source = tmp_path / "source.conf"
    target = tmp_path / "target.xml"
    source.write_text("config firewall address\nend\n")
    target.write_text("<config/>")
    result = CliRunner().invoke(migration_cli.cli, [
        "migrate", "-i", str(source), "-o", str(tmp_path / "out"),
        "--target-config", str(target),
    ])
    assert result.exit_code != 0
    assert "source-only conversion" in result.output
    assert not (tmp_path / "out").exists()


def test_retired_cli_deployment_commands_are_unregistered():
    assert "deploy" not in migration_cli.cli.commands
    assert "commit" not in migration_cli.cli.commands
