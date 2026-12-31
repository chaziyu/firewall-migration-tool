"""Command-line entry point for the Firewall Migration Tool."""

from __future__ import annotations

import json
from pathlib import Path

import click
import yaml

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.errors import ApplicationError
from fwmigrate.application.source.intake import compute_source_digest_bytes
from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.engine import ConversionEngine
from fwmigrate.conversion.registry import conversion_pairs
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters

register_builtin_source_reporters()
register_builtin_conversion_pairs()


def _engine() -> ConversionEngine:
    return ConversionEngine(registry=conversion_pairs)


@click.group()
def cli():
    """Universal Multi-Vendor Firewall Migration Platform."""


@cli.command()
def vendors():
    """List all registered source-reporting vendor plugins and conversion pairs."""
    click.echo("\n--- Supported Source Vendors ---")
    for s in source_reporters.list():
        click.echo(
            f"  • {s.vendor_id:<15} : {s.display_name} "
            f"(Ext: {', '.join(s.supported_extensions)})"
        )

    click.echo("\n--- Conversion Pairs (Offline Export) ---")
    grouped: dict[str, list[str]] = {}
    for pair in _engine().list_pairs():
        grouped.setdefault(pair["source_vendor"], []).append(pair["target_vendor"])
    for src, targets in grouped.items():
        click.echo(f"  • {src:<15} -> {', '.join(targets)}")


@cli.command()
@click.option('--input', '-i', required=True, type=click.Path(exists=True), help='Vendor-native source configuration file')
@click.option('--output', '-o', required=True, type=click.Path(), help='Output directory')
@click.option('--source-vendor', type=str, default='fortigate', help='Registered source vendor identifier')
@click.option('--target-vendor', type=str, default='palo_alto', help='Registered target vendor identifier')
@click.option('--scope', type=click.Choice(['full', 'addresses', 'services', 'objects']), default='full', show_default=True, help='Supported conversion scope')
@click.option('--options', type=click.Path(exists=True), help='YAML or JSON file with explicit pair-specific conversion options and mappings')
@click.option('--format', 'output_format', type=click.Choice(['set', 'cli', 'conf', 'json']), default='set', show_default=True, help='Output format')
def migrate(input, output, source_vendor, target_vendor, scope, options, output_format):
    """Convert a supported directional firewall pair using the unified offline engine."""
    try:
        reg = conversion_pairs.get(source_vendor, target_vendor)
    except KeyError as exc:
        raise click.ClickException(str(exc)) from exc

    if output_format != "json" and output_format not in reg.supported_formats:
        raise click.ClickException(
            f"Use --format {' or '.join(reg.supported_formats)} for {reg.source_vendor} -> {reg.target_vendor}"
        )

    raw_text = Path(input).read_text(encoding="utf-8", errors="replace")
    source_text = sanitize_source(reg.source_vendor, raw_text)
    source_digest = compute_source_digest_bytes(source_text.encode("utf-8"), reg.source_vendor)
    analysis = source_reporters.get(reg.source_vendor).analyze_source(source_text)
    entry = AnalysisResult(
        source_vendor=reg.source_vendor,
        source_digest=source_digest,
        source_name=Path(input).name,
        analysis=analysis,
    )

    option_data: dict = {}
    if options:
        loaded = yaml.safe_load(Path(options).read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise click.ClickException("Options file must contain a YAML/JSON object")
        option_data = loaded

    engine = _engine()
    try:
        conv = engine.convert(
            entry,
            pair_id=reg.pair_id,
            scope=scope,
            options=option_data,
        )
        out_dir = Path(output)
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / conv.output.download_filename
        out_file.write_bytes(conv.output.command_text.encode("utf-8"))
        report_file = out_dir / "conversion_report.json"
        report_file.write_text(
            json.dumps(conv.output.report, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        click.echo(f"Conversion {conv.pair} ({conv.status.value}): {len(conv.output.commands)} commands -> {out_file}")
        if conv.status.value in {"blocked", "needs_input"} and not conv.output.commands:
            raise click.ClickException(
                f"Conversion did not produce executable commands (status={conv.status.value}). See {report_file}."
            )
    except ApplicationError as exc:
        raise click.ClickException(str(exc)) from exc


@cli.command()
@click.option('--port', default=5000, show_default=True, type=click.IntRange(1, 65535))
@click.option('--host', default='127.0.0.1', show_default=True,
              type=click.Choice(['127.0.0.1', '::1', 'localhost']))
def serve(port, host):
    """Start the loopback-only development web interface."""
    from fwmigrate.web_asgi import create_asgi_app
    from fwmigrate.web_support.local_server import run_local_server

    context = click.get_current_context().obj or {}
    app = create_asgi_app(config={'WEB_MODE': 'local', 'LOCAL_AI_TOKEN': context.get('local_ai_token')})
    url_host = f'[{host}]' if ':' in host else host
    click.echo(f"Starting development server on http://{url_host}:{port}")
    run_local_server(app, host=host, port=port)


if __name__ == '__main__':
    cli()
