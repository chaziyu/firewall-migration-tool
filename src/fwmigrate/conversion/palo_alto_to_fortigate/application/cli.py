"""Offline PAN-OS -> FortiGate 7.4.6 CLI export."""

from __future__ import annotations

from pathlib import Path

import click
import yaml

from fwmigrate.application.source.intake import compute_source_digest_bytes
from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.source_reporting import source_reporters

from .workflow import generate_all_ready, prepare_design, write_files


def run_cli(*, input_path, output_path, format, mapping_path, target_config_path=None):
    if format != "cli":
        raise click.ClickException("Use --format cli for FortiGate output or --format set for PAN-OS output")
    if target_config_path:
        raise click.ClickException("PAN-OS to FortiGate supports offline source-only conversion; use --zone-map for target mappings")
    try:
        mapping = yaml.safe_load(Path(mapping_path).read_text(encoding="utf-8")) if mapping_path else {}
    except yaml.YAMLError as exc:
        raise click.ClickException("Target mapping YAML is invalid") from exc
    if mapping is None:
        mapping = {}
    if not isinstance(mapping, dict):
        raise click.ClickException("Target mapping YAML must contain an object")

    try:
        source_text = sanitize_source("palo_alto", Path(input_path).read_text(encoding="utf-8"))
        source_digest = compute_source_digest_bytes(source_text.encode("utf-8"), "palo_alto")
        analysis = source_reporters.get("palo_alto").analyze_source(source_text)
        prepared = prepare_design(analysis, mapping, source_digest)
        artifact = generate_all_ready(prepared, source_digest)
        write_files(artifact, output_path)
    except (ValueError, TypeError, KeyError) as exc:
        raise click.ClickException("Invalid PAN-OS to FortiGate migration input or mappings") from exc

    click.echo(f"Generated {artifact['command_count']} CLI lines in {output_path}")
    click.echo(f"Plan status: {artifact['report']['plan_status']}; FortiGate live deployment is disabled")
