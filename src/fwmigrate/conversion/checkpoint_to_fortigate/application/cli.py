"""Offline Check Point R81 to FortiOS 7.4.6 CLI export."""

import hashlib
import json
from pathlib import Path

import click
import yaml

from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.source_reporting import source_reporters

from ..rendering.fortigate import FGCLIRenderer
from .workflow import build_review, export_decisions


def run_cli(*, input_path, output_path, format, mapping_path, target_config_path):
    if format not in {"conf", "cli"}:
        raise click.ClickException("Use --format conf or cli for Check Point to FortiGate")
    mappings = {}
    if mapping_path:
        try:
            mappings = yaml.safe_load(Path(mapping_path).read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise click.ClickException("Check Point to FortiGate mapping YAML is invalid") from exc
        if not isinstance(mappings, dict):
            raise click.ClickException("Check Point to FortiGate mapping YAML must contain an object")

    metadata = mappings.pop("target_evidence", None)
    target = target_text = None
    if target_config_path:
        try:
            target_text = sanitize_source("fortigate", Path(target_config_path).read_text(encoding="utf-8"))
            target = source_reporters.get("fortigate").analyze_source(target_text)
        except (ValueError, TypeError, KeyError) as exc:
            raise click.ClickException("Invalid FortiGate destination snapshot") from exc

    source_text = sanitize_source("checkpoint", Path(input_path).read_text(encoding="utf-8"))
    source_digest = hashlib.sha256(source_text.encode("utf-8") + b"\0checkpoint").hexdigest()
    analysis = source_reporters.get("checkpoint").analyze_source(source_text)
    try:
        review = build_review(
            analysis,
            mappings,
            source_digest,
            target=target,
            target_source_text=target_text,
            target_metadata=metadata,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise click.ClickException("Invalid Check Point to FortiGate source or mappings") from exc

    rendered = FGCLIRenderer().render(review["plan"])
    folder = Path(output_path)
    FGCLIRenderer().write_files(rendered, folder)
    (folder / "migration_decisions.json").write_text(
        json.dumps(
            export_decisions(source_digest, review["options"].to_dict()),
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    click.echo(f"Generated {rendered.command_count} FortiOS CLI lines in {output_path}")
    click.echo(f"Plan status: {rendered.report['plan_status']}; FortiGate live deployment is disabled")
