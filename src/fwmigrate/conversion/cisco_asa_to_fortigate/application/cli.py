"""Offline Cisco ASA -> FortiGate (7.4.6) CLI export."""

from __future__ import annotations

import hashlib
from pathlib import Path

import click
import yaml

from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.source_reporting import source_reporters

from ..options import ASAFGMigrationOptions
from .workflow import build_bundle_files, run_migration_pipeline


def run_cli(*, input_path, output_path, format, mapping_path, target_config_path):
    if format not in {"conf", "cli"}:
        raise click.ClickException("Use --format conf (or cli) for Cisco ASA to FortiGate")
    try:
        options_data = yaml.safe_load(Path(mapping_path).read_text(encoding="utf-8")) if mapping_path else {}
    except yaml.YAMLError as exc:
        raise click.ClickException("Target mapping YAML is invalid") from exc
    if not isinstance(options_data, dict):
        raise click.ClickException("Target mapping YAML must contain an object")

    source_text = sanitize_source("cisco_asa", Path(input_path).read_text(encoding="utf-8"))
    analysis = source_reporters.get("cisco_asa").analyze_source(source_text)
    source_digest = hashlib.sha256(source_text.encode("utf-8") + b"\0cisco_asa").hexdigest()

    target = None
    target_digest = None
    if target_config_path:
        target_text = sanitize_source("fortigate", Path(target_config_path).read_text(encoding="utf-8"))
        target = source_reporters.get("fortigate").analyze_source(target_text)
        target_digest = hashlib.sha256(target_text.encode("utf-8") + b"\0fortigate").hexdigest()

    options = ASAFGMigrationOptions(**options_data)
    result = run_migration_pipeline(analysis, options, target=target, target_digest=target_digest)
    files = build_bundle_files(result, source_digest=source_digest)

    folder = Path(output_path)
    folder.mkdir(parents=True, exist_ok=True)
    for filename, payload in files.items():
        (folder / filename).write_bytes(payload)

    click.echo(f"Generated candidate_config.conf ({len(result.candidate_commands)} lines) in {folder}")
    click.echo(f"Deployment ready: {result.plan.deployment_ready}")
    if result.plan.deployment_blockers:
        click.echo(f"Blockers: {len(result.plan.deployment_blockers)}")
