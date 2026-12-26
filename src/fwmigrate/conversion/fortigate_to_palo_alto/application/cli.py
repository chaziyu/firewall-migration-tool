"""Offline FortiGate -> PAN-OS 11.1 CLI export."""

from __future__ import annotations

from pathlib import Path

import click
import yaml

from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.source_reporting import source_reporters

from .. import PANMigrationOptions, run_migration_pipeline
from ..rendering.renderer import PANSetRenderer


def run_cli(*, input_path, output_path, format, mapping_path, target_config_path=None):
    if format != "set":
        raise click.ClickException("Use --format cli for FortiGate output or --format set for PAN-OS output")
    if target_config_path:
        raise click.ClickException("FortiGate to PAN-OS supports offline source-only conversion; use --zone-map for target mappings")
    try:
        mapping = yaml.safe_load(Path(mapping_path).read_text(encoding="utf-8")) if mapping_path else {}
    except yaml.YAMLError as exc:
        raise click.ClickException("Target mapping YAML is invalid") from exc
    if mapping is None:
        mapping = {}
    if not isinstance(mapping, dict):
        raise click.ClickException("Target mapping YAML must contain an object")

    input_text = sanitize_source("fortigate", Path(input_path).read_text(encoding="utf-8"))
    analysis = source_reporters.get("fortigate").analyze_source(input_text)
    result = run_migration_pipeline(
        analysis.extracted.config,
        analysis.derived,
        options=PANMigrationOptions(**mapping),
        workflow_mode="OFFLINE_EXPORT",
        include_interface_zones=True,
        source_inventory=analysis.extracted.source_objects,
    )
    PANSetRenderer().write_files(result.rendered, output_path)
    click.echo(f"Generated {len(result.rendered.commands)} commands in {output_path}")
    click.echo(f"Plan status: {result.artifact_status}")
    click.echo(f"Validation findings: {len(result.validation.issues)}")
    click.echo(f"Unresolved required mappings: {len(result.unresolved_decisions)}")
    click.echo(
        f"Unplanned source configuration: {result.coverage['unplanned_count']} source-only records; "
        f"{result.coverage.get('outside_scope_count', 0)} outside scope"
    )
    click.echo(f"Migration report: {Path(output_path) / 'migration_report.json'}")
