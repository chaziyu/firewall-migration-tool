"""Command-line entry point for the Firewall Migration Tool."""

from pathlib import Path
import os
import click

from fwmigrate.application.errors import ApplicationError
from fwmigrate.conversion.builtin import register_builtin_migration_planners, register_builtin_migration_workflows
from fwmigrate.conversion.fortigate_to_palo_alto import PANAutomationMode, run_migration_pipeline
from fwmigrate.conversion.fortigate_to_palo_alto.target.suggestions import target_devices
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
@click.option('--target-device', type=str, help='Target PAN-OS device/serial when XML contains more than one device')
@click.option('--target-intent', type=click.Path(exists=True, dir_okay=False), help='Engineer target-intent YAML')
@click.option(
    '--automation-mode',
    type=click.Choice([item.value for item in PANAutomationMode], case_sensitive=False),
    default=PANAutomationMode.VERIFIED_AND_DERIVED.value,
    show_default=True,
    help='Deterministic mapping automation policy',
)
@click.option('--format', type=click.Choice(['xml', 'set', 'cli', 'conf', 'cfg', 'bundle', 'json']), default='set', show_default=True, help='Output format')
@click.pass_context
def migrate(ctx, input, output, source_vendor, target_vendor, zone_map, target_config,
            target_device, target_intent, automation_mode, format):
    """Plan and render a supported directional migration pair."""
    import yaml
    from fwmigrate.application.migration.execution import MigrationExecutionService

    deps = _cli_dependencies()
    exec_service = MigrationExecutionService(deps)
    pair = (source_vendor.casefold(), target_vendor.casefold())
    if pair not in {("fortigate", "palo_alto"), ("palo_alto", "fortigate")}:
        explicit_pan_options = any(
            ctx.get_parameter_source(name).name != "DEFAULT"
            for name in ("target_device", "target_intent", "automation_mode")
        )
        try:
            exec_service.run_cli_pair(
                source_vendor=source_vendor,
                target_vendor=target_vendor,
                input_path=input,
                output_path=output,
                zone_map_path=zone_map,
                target_config_path=target_config,
                output_format=format,
                explicit_pan_options=explicit_pan_options,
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
        if target_device or target_intent:
            raise click.ClickException("Reverse-pair target choices belong in --zone-map; target-device and target-intent are PAN-OS target options")
        try:
            input_text = Path(input).read_text(encoding="utf-8")
            target_text = Path(target_config).read_text(encoding="utf-8") if target_config else None
            rendered = exec_service.run_cli_palo_alto_to_fortigate(
                input_text=input_text,
                mapping=mapping,
                target_text=target_text,
                output_path=output,
            )
        except (ValueError, TypeError, KeyError) as exc:
            raise click.ClickException("Invalid PAN-OS to FortiGate migration input or mappings") from exc
        click.echo(f"Generated {len(rendered.commands)} CLI lines in {output}")
        click.echo(f"Plan status: {rendered.report['plan_status']}; FortiGate live deployment is disabled")
        return

    intent = Path(target_intent).read_text(encoding="utf-8") if target_intent else None
    input_text = Path(input).read_text(encoding="utf-8")
    target_text = Path(target_config).read_text(encoding="utf-8") if target_config else None
    try:
        result = exec_service.run_cli_fortigate_to_palo_alto(
            input_text=input_text,
            mapping=mapping,
            target_text=target_text,
            target_device=target_device,
            target_intent=intent,
            automation_mode=automation_mode,
            output_path=output,
            target_devices_fn=target_devices,
            run_pipeline_fn=run_migration_pipeline,
        )
    except ApplicationError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Generated {len(result.rendered.commands)} commands in {output}")
    click.echo(f"Plan status: {result.artifact_status}")
    click.echo(f"Validation findings: {len(result.validation.issues)}")
    click.echo(f"Unresolved required mappings: {len(result.unresolved_decisions)}")
    coverage_counts = result.coverage['counts']
    click.echo(f"Unplanned source configuration: {result.coverage['unplanned_count']} "
               f"({coverage_counts['RECOMMENDATION_ONLY']} recommendation-only, "
               f"{coverage_counts['SOURCE_ONLY']} source-only)")
    click.echo(f"Migration report: {Path(output) / 'migration_report.json'}")


@cli.command()
@click.argument('commands_file', type=click.Path(exists=True, dir_okay=False))
@click.option('--host', required=True)
@click.option('--port', default=22, show_default=True, type=click.IntRange(1, 65535))
@click.option('--username', required=True)
@click.option('--password', hide_input=True, help='Ignored; CLI deployment is disabled.')
def deploy(commands_file, host, port, username, password):
    """Disabled: use the reviewed web candidate workflow."""
    raise click.ClickException('CLI deployment is disabled. Use the web workflow to approve the design, prepare and validate the candidate, then explicitly commit.')


@cli.command()
@click.option('--host', required=True)
@click.option('--port', default=22, show_default=True, type=click.IntRange(1, 65535))
@click.option('--username', required=True)
@click.option('--password', hide_input=True, help='Ignored; CLI commit is disabled.')
def commit(host, port, username, password):
    """Disabled: use the reviewed web candidate workflow."""
    raise click.ClickException('CLI commit is disabled. Use the web workflow to commit an artifact-bound validated candidate.')


@cli.command()
@click.option('--port', default=None, type=click.IntRange(0, 65535),
              help='Port (default: 5000 locally; 0 for OS-assigned LAN port).')
@click.option('--host', default='127.0.0.1', show_default=True,
              help='Interface to bind. Live device access is available only on loopback.')
@click.option('--lan', is_flag=True, default=False,
              help='Enable isolated LAN lab hosting with Waitress, no login, and conservative limits.')
@click.option('--threads', default=4, show_default=True, type=click.IntRange(1, 32),
              help='Waitress worker threads for LAN/public hosting.')
@click.option('--interface-name', default=None, help='Interface label for the LAN startup banner.')
@click.option('--dns-hostname', default=None, help='Optional internal DNS hostname to allow and display.')
@click.option('--open-browser', is_flag=True, help='Open the LAN URL after the server is ready.')
def serve(port, host, lan, threads, interface_name, dns_hostname, open_browser):
    """Start the migration web interface."""
    from fwmigrate.web import create_app
    from fwmigrate.web_support.lan_server import (
        build_lan_app_config,
        format_lan_banner,
        is_loopback_host,
        run_waitress_server,
    )

    port = (0 if lan else 5000) if port is None else port
    if port == 0 and not lan:
        raise click.ClickException('Automatic port selection is available only in LAN mode.')
    if open_browser and not lan:
        raise click.ClickException('--open-browser requires --lan.')

    if is_loopback_host(host):
        if lan:
            raise click.ClickException("LAN hosting mode requires a non-loopback --host address.")
        context = click.get_current_context().obj or {}
        app = create_app({'WEB_MODE': 'local', 'LOCAL_AI_TOKEN': context.get('local_ai_token')})
        click.echo(f"Starting web server on http://{host}:{port}")
        app.run(host=host, port=port, debug=False)
        return

    try:
        config = build_lan_app_config(host=host, lan_mode=lan, dns_hostname=dns_hostname)
        context = click.get_current_context().obj or {}
        token = context.get('lan_ctc_test_token')
        host_token = context.get('lan_ctc_host_token')
        if lan and token:
            from ipaddress import IPv4Address, IPv4Network
            if not any(IPv4Address(host) in IPv4Network(net) for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
                raise click.ClickException('CTC test mode requires an RFC1918 LAN address.')
            if not host_token or host_token == token:
                raise click.ClickException('CTC test mode requires separate host and tester authorization.')
            config.update(LAN_CTC_TEST_MODE=True, LAN_CTC_TEST_TOKEN=token,
                          LAN_CTC_HOST_TOKEN=host_token, MAX_CONCURRENT_AI_REQUESTS=3)
            if not os.environ.get('FWMIGRATE_MAX_CONCURRENT_REQUESTS'):
                config['MAX_CONCURRENT_REQUESTS'] = 4
        app = create_app(config)
    except (RuntimeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

    if lan:
        def report_bound_port(bound_port: int) -> None:
            click.echo(format_lan_banner(
                host=host,
                port=bound_port,
                interface_name=interface_name,
                dns_hostname=dns_hostname,
            ))
            if config.get('LAN_CTC_TEST_MODE'):
                click.echo('CTC AI : Import once in the automatically opened host browser; authorized testers share the temporary provider.')
                click.echo('Private tester link (not the host management link; share only with approved testers):')
                click.echo(f'http://{host}:{bound_port}/#fw-lan-ctc={token}')

        run_waitress_server(app, host=host, port=port, threads=threads,
                            on_bound=report_bound_port, open_browser=open_browser)
    else:
        click.echo(f"Starting web server on http://{host}:{port}")
        run_waitress_server(app, host=host, port=port, threads=threads)


if __name__ == '__main__':
    cli()
