"""Offline Cisco ASA -> FortiGate (7.4.6) CLI export."""

from __future__ import annotations

import hashlib
from pathlib import Path

import click
import yaml

from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.source_reporting import source_reporters

from .workflow import generate_all_ready, prepare_design, write_files


def run_cli(*, input_path, output_path, format, mapping_path, target_config_path=None, planning_scope="full"):
    if format not in {"conf", "cli"}:
        raise click.ClickException("Use --format conf (or cli) for Cisco ASA to FortiGate")
    if target_config_path:
        raise click.ClickException("Destination configurations are not supported for this offline conversion")
    try:
        options_data = yaml.safe_load(Path(mapping_path).read_text(encoding="utf-8")) if mapping_path else {}
    except yaml.YAMLError as exc:
        raise click.ClickException("Target mapping YAML is invalid") from exc
    if options_data is None:
        options_data = {}
    if not isinstance(options_data, dict):
        raise click.ClickException("Target mapping YAML must contain an object")

    source_text = sanitize_source("cisco_asa", Path(input_path).read_text(encoding="utf-8"))
    analysis = source_reporters.get("cisco_asa").analyze_source(source_text)
    source_digest = hashlib.sha256(source_text.encode("utf-8") + b"\0cisco_asa").hexdigest()

    prepared = prepare_design(analysis, options_data, source_digest, planning_scope=planning_scope)
    artifact = generate_all_ready(prepared, source_digest)
    out_file = write_files(artifact, output_path)

    click.echo(f"Generated {out_file.name} ({artifact['command_count']} lines) in {Path(output_path)}")
    click.echo(f"Plan status: {artifact['report']['plan_status']}")
