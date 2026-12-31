"""Deterministic Palo Alto set-command rendering."""

import json
from dataclasses import dataclass
from pathlib import Path

from . import cli_paths
from .report import build_report
from .serialization import _serialize
from ..plan_dependencies import target_identity
from ..approval import approve_plan
from fwmigrate.conversion.fortigate_to_palo_alto.models import PANMigrationPlan, PANMigrationStatus
from ..target.plan_validation import PANRenderDisposition, item_key
from fwmigrate.conversion.fortigate_to_palo_alto.validation import MigrationValidationResult


@dataclass(frozen=True, slots=True)
class RenderedMigration:
    commands: tuple[str, ...]
    report: dict


class PANSetRenderer:
    def render(self, plan: PANMigrationPlan, validation: MigrationValidationResult | None = None, *,
               dispositions=None, render_blockers=None, decision_keys=None,
               configure_paths=None, virtual_router_names=()) -> RenderedMigration:
        rendered, _ = self._render_with_validation(
            plan, validation, dispositions=dispositions, render_blockers=render_blockers,
            decision_keys=decision_keys, configure_paths=configure_paths,
            virtual_router_names=virtual_router_names,
        )
        return rendered

    def _render_with_validation(self, plan, validation=None, *, dispositions=None,
                                render_blockers=None, decision_keys=None,
                                configure_paths=None, virtual_router_names=()):
        approved = approve_plan(plan, dispositions=dispositions, blockers=render_blockers)
        if validation is not None and validation != approved.validation:
            raise ValueError("validation result does not match this migration plan")
        return self._render_approved(approved, decision_keys=decision_keys,
                                     configure_paths=configure_paths, virtual_router_names=virtual_router_names)

    def _render_approved(self, approved, *, decision_keys=None, configure_paths=None, virtual_router_names=()):
        plan, validation = approved.plan, approved.validation
        allowed = validation.renderable_item_keys
        dispositions, render_blockers = approved.dispositions, approved.blockers
        decision_keys = decision_keys or {}
        disposition = lambda item: dispositions.get(item_key(item), PANRenderDisposition.CREATE
            if item.status is PANMigrationStatus.SUPPORTED else PANRenderDisposition.BLOCK)
        can_create = lambda item: disposition(item) in {PANRenderDisposition.CREATE, PANRenderDisposition.CONFIGURE}
        def paths_for(item, factory):
            if disposition(item) is PANRenderDisposition.CONFIGURE:
                paths = (configure_paths or {}).get(item_key(item), ())
                if not paths:
                    raise ValueError("CONFIGURE requires validated additive command paths")
                return paths
            return factory(item)
        commands = []
        management_profiles = [(item, cli_paths.management_profile(item)) for item in plan.management_profiles
            if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)]
        vpn_profiles = [
            (item, paths_for(item, factory))
            for family, factory in (("ike_crypto_profiles", cli_paths.ike_crypto_profile),
                                    ("ipsec_crypto_profiles", cli_paths.ipsec_crypto_profile))
            for item in getattr(plan, family)
            if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)
        ]
        interface_items = [
            (item, paths_for(item, cli_paths.interface))
            for item in plan.interfaces
            if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)
        ]
        interface_items.sort(key=lambda entry: bool(entry[0].parent))
        interface_pre = [
            (item, [path for path in paths if path[0] == "device_pre"])
            for item, paths in interface_items
        ]
        interface_pre = [(item, paths) for item, paths in interface_pre if paths]
        interface_imports = [
            (item, [path for path in paths if path[0] == "vsys"])
            for item, paths in interface_items
        ]
        interface_imports = [(item, paths) for item, paths in interface_imports if paths]
        interface_post = [
            (item, [path for path in paths if path[0] == "device_post"])
            for item, paths in interface_items
        ]
        interface_post = [(item, paths) for item, paths in interface_post if paths]

        scopes = (("addresses", cli_paths.address), ("address_groups", cli_paths.address_group),
                  ("services", cli_paths.service), ("service_groups", cli_paths.service_group),
                  ("schedules", cli_paths.schedule), ("zones", cli_paths.zone),
                  ("nat_rules", cli_paths.nat_rule), ("security_rules", cli_paths.security_rule))
        vsys_items = [*interface_imports, *[
            (item, paths_for(item, path)) for name, path in scopes for item in getattr(plan, name)
            if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)
        ]]
        vsys_commands = []
        item_commands = {
            _key(item): [_serialize(("vsys", item.target_vsys, *path[1:]))
                         if path[0] == "vsys" else _serialize(path[1:]) for path in paths]
            for item, paths in interface_items
        }
        for vsys in dict.fromkeys(item.target_vsys for item, _ in vsys_items if item.target_vsys is not None):
            scoped_items = [(item, paths) for item, paths in vsys_items if item.target_vsys == vsys]
            vsys_commands.extend(self._render_vsys_scope(vsys, scoped_items))
            for item, paths in scoped_items:
                item_commands.setdefault(_key(item), []).extend(
                    command for command in (_serialize(("vsys", vsys, *path[1:])) for path in paths)
                    if command not in item_commands.setdefault(_key(item), [])
                )
        routes = [(item, cli_paths.static_route(item)) for item in plan.static_routes
                  if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)]
        item_commands.update({_key(item): [_serialize(path[1:]) for path in paths] for item, paths in management_profiles})
        item_commands.update({_key(item): [_serialize(path[1:]) for path in paths] for item, paths in vpn_profiles})
        dhcp_servers = [(item, cli_paths.dhcp_server(item)) for item in plan.dhcp_servers
                        if item.status is PANMigrationStatus.SUPPORTED and _key(item) in allowed and can_create(item)]
        item_commands.update({_key(item): [_serialize(path[1:]) for path in paths] for item, paths in routes})
        item_commands.update({_key(item): [_serialize(path[1:]) for path in paths] for item, paths in dhcp_servers})
        commands.extend(self._render_device_scope(management_profiles))
        commands.extend(self._render_device_scope(vpn_profiles))
        commands.extend(self._render_device_scope(interface_pre))
        commands[0:0] = [_serialize(("network", "virtual-router", name)) for name in dict.fromkeys(virtual_router_names)]
        commands.extend(vsys_commands)
        device_tail = [*interface_post, *dhcp_servers, *routes]
        commands.extend(self._render_device_scope(device_tail))
        return RenderedMigration(tuple(commands), build_report(plan, commands, validation, item_commands,
                                                          dispositions, render_blockers, decision_keys)), validation

    def _render_vsys_scope(self, vsys, items):
        return [_serialize(("vsys", vsys, *path[1:])) for _, paths in items for path in paths]

    def _render_device_scope(self, items):
        if not items:
            return []
        commands = []
        commands.extend(_serialize(path[1:]) for _, paths in items for path in paths)
        return commands

    def write_files(self, rendered: RenderedMigration, output: str | Path) -> None:
        output = Path(output)
        output.mkdir(parents=True, exist_ok=True)
        (output / "palo_alto_config.set").write_text("\n".join(rendered.commands), encoding="utf-8")
        (output / "migration_report.json").write_text(json.dumps(rendered.report, indent=2), encoding="utf-8")

def _key(item):
    return target_identity(item)
