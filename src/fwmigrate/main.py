"""Command-line entry point for the Firewall Migration Tool."""

from pathlib import Path
import click

from fwmigrate.application.errors import ApplicationError
from fwmigrate.conversion.builtin import register_builtin_migration_planners, register_builtin_migration_workflows
from fwmigrate.conversion.fortigate_to_palo_alto import run_migration_pipeline
from fwmigrate.conversion.workflow_registry import migration_workflows
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters

register_builtin_source_reporters()
register_builtin_migration_planners()
register_builtin_migration_workflows()


def _cli_dependencies():
    from fwmigrate.application.dependencies import build_application_dependencies

    return build_application_dependencies(
        source_reporters=source_reporters,
        migration_workflows=migration_workflows,
    )


@click.group()
def cli():
    """Universal Multi-Vendor Firewall Migration Platform."""
    pass


@cli.command()
def vendors():
    """List all registered source-reporting vendor plugins."""
    from fwmigrate.application.migration.design import MigrationDesignService

    click.echo("\n--- Supported Source Vendors ---")
    for s in source_reporters.list():
        click.echo(
            f"  • {s.vendor_id:<15} : {s.display_name} "
            f"(Ext: {', '.join(s.supported_extensions)})"
        )

    click.echo("\n--- Migration Planning Pairs (Offline Export) ---")
    grouped: dict[str, list[str]] = {}
    for w in MigrationDesignService(_cli_dependencies()).list_pairs():
        grouped.setdefault(w["source_vendor"], []).append(w["target_vendor"])
    for src, targets in grouped.items():
        click.echo(f"  • {src:<15} -> {', '.join(targets)}")


@cli.command()
@click.option('--input', '-i', required=True, type=click.Path(exists=True), help='Vendor-native source configuration file')
@click.option('--output', '-o', required=True, type=click.Path(), help='Output directory')
@click.option('--source-vendor', type=str, default='fortigate', help='Registered source vendor identifier')
@click.option('--target-vendor', type=str, default='palo_alto', help='Registered target vendor identifier')
@click.option('--zone-map', type=click.Path(exists=True), help='YAML file with explicit pair-specific target mappings')
@click.option('--target-config', type=click.Path(exists=True, dir_okay=False), help='Vendor-native target configuration evidence')
@click.option('--format', type=click.Choice(['xml', 'set', 'cli', 'conf', 'cfg', 'bundle', 'json']), default='set', show_default=True, help='Output format')
def migrate(input, output, source_vendor, target_vendor, zone_map, target_config, format):
    """Plan and render a supported directional migration pair."""
    import yaml
    from fwmigrate.application.migration.execution import MigrationExecutionService

    deps = _cli_dependencies()
    exec_service = MigrationExecutionService(deps)
    pair = (source_vendor.casefold(), target_vendor.casefold())
    if pair not in {("fortigate", "palo_alto"), ("palo_alto", "fortigate")}:
        try:
            exec_service.run_cli_pair(
                source_vendor=source_vendor,
                target_vendor=target_vendor,
                input_path=input,
                output_path=output,
                zone_map_path=zone_map,
                target_config_path=target_config,
                output_format=format,
            )
        except ApplicationError as exc:
            raise click.ClickException(str(exc)) from exc
        return
    if format != ("cli" if pair[0] == "palo_alto" else "set"):
        raise click.ClickException("Use --format cli for FortiGate output or --format set for PAN-OS output")

    mapping = {}
    if zone_map:
        with open(zone_map, encoding="utf-8") as stream:
            mapping = yaml.safe_load(stream) or {}
        if not isinstance(mapping, dict):
            raise click.ClickException("Target mapping YAML must contain an object")

    if pair == ("palo_alto", "fortigate"):
        if target_config:
            raise click.ClickException("PAN-OS to FortiGate supports offline source-only conversion; use --zone-map for target mappings")
        try:
            input_text = Path(input).read_text(encoding="utf-8")
            artifact = exec_service.run_cli_palo_alto_to_fortigate(
                input_text=input_text,
                mapping=mapping,
                output_path=output,
            )
        except (ValueError, TypeError, KeyError) as exc:
            raise click.ClickException("Invalid PAN-OS to FortiGate migration input or mappings") from exc
        click.echo(f"Generated {artifact['command_count']} CLI lines in {output}")
        click.echo(f"Plan status: {artifact['report']['plan_status']}; FortiGate live deployment is disabled")
        return

    if target_config:
        raise click.ClickException("FortiGate to PAN-OS supports offline source-only conversion; use --zone-map for target mappings")
    input_text = Path(input).read_text(encoding="utf-8")
    try:
        result = exec_service.run_cli_fortigate_to_palo_alto(
            input_text=input_text,
            mapping=mapping,
            output_path=output,
            run_pipeline_fn=run_migration_pipeline,
        )
    except ApplicationError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Generated {len(result.rendered.commands)} commands in {output}")
    click.echo(f"Plan status: {result.artifact_status}")
    click.echo(f"Validation findings: {len(result.validation.issues)}")
    click.echo(f"Unresolved required mappings: {len(result.unresolved_decisions)}")
    click.echo(f"Unplanned source configuration: {result.coverage['unplanned_count']} source-only records; "
               f"{result.coverage.get('outside_scope_count', 0)} outside scope")
    click.echo(f"Migration report: {Path(output) / 'migration_report.json'}")


@cli.command()
@click.option('--port', default=5000, show_default=True, type=click.IntRange(1, 65535))
@click.option('--host', default='127.0.0.1', show_default=True,
              type=click.Choice(['127.0.0.1', '::1', 'localhost']))
def serve(port, host):
    """Start the loopback-only development web interface."""
    from fwmigrate.web import create_app

    context = click.get_current_context().obj or {}
    app = create_app({'WEB_MODE': 'local', 'LOCAL_AI_TOKEN': context.get('local_ai_token')})
    url_host = f'[{host}]' if ':' in host else host
    click.echo(f"Starting development server on http://{url_host}:{port}")
    app.run(host=host, port=port, debug=False)


if __name__ == '__main__':
    cli()
