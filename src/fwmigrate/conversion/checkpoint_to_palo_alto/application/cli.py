"""Source-only Check Point to Palo Alto PAN-OS CLI export."""
from pathlib import Path

import click
import yaml

from fwmigrate.application.source.intake import compute_source_digest_bytes
from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.source_reporting import source_reporters
from .workflow import generate_all_ready, prepare_design, write_files


def run_cli(*, input_path, output_path, format, mapping_path, target_config_path):
    if format not in ('set',):
        raise click.ClickException("Unsupported Check Point to Palo Alto PAN-OS output format")
    if target_config_path:
        raise click.ClickException("Destination configurations are not supported for this offline conversion")
    try:
        mappings = yaml.safe_load(Path(mapping_path).read_text(encoding="utf-8")) if mapping_path else {}
        mappings = {} if mappings is None else mappings
        if not isinstance(mappings, dict) or "target_evidence" in mappings:
            raise ValueError("Only source-only mapping options are accepted")
        source = sanitize_source("checkpoint", Path(input_path).read_text(encoding="utf-8"))
        digest = compute_source_digest_bytes(source.encode("utf-8"), "checkpoint")
        analysis = source_reporters.get("checkpoint").analyze_source(source)
        prepared = prepare_design(analysis, mappings, digest)
        artifact = generate_all_ready(prepared, digest)
        write_files(artifact, output_path)
    except (ValueError, TypeError, KeyError, yaml.YAMLError) as exc:
        raise click.ClickException("Invalid Check Point source or mapping options") from exc
    click.echo(f"Generated {artifact['command_count']} Palo Alto PAN-OS commands in {output_path}")
    click.echo(f"Plan status: {artifact['report']['plan_status']}. Apply and validate manually.")
