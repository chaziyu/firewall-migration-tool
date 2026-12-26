"""Command-line entry point for the Firewall Migration Tool."""

import click

from fwmigrate.application.errors import ApplicationError
from fwmigrate.conversion.builtin import register_builtin_migration_planners, register_builtin_migration_workflows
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
    from fwmigrate.application.migration.execution import MigrationExecutionService

    exec_service = MigrationExecutionService(_cli_dependencies())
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
