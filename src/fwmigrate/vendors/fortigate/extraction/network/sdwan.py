from __future__ import annotations

from typing import Protocol

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_config,
    evaluate_edit,
    evaluate_edit_sequence,
    iter_section_configs,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.network.sdwan import (
    FGSDWANHealthCheck,
    FGSDWANHealthCheckSLA,
    FGSDWANMember,
    FGSDWANService,
    FGSDWANServiceSLA,
    FGSDWANSettings,
    FGSDWANZone,
)
from fwmigrate.vendors.fortigate.nodes import ConfigNode


class SDWANConfig(Protocol):
    """Minimal destination required by SD-WAN extraction."""

    sdwan_settings: list[FGSDWANSettings]
    virtual_wan_links: list[FGSDWANSettings]


def extract_sdwan(
    tree: SectionIndex,
    config: SDWANConfig,
) -> None:
    """
    Extract FortiGate SD-WAN and legacy virtual-wan-link source configurations.

    One FGSDWANSettings object is created for each VDOM containing
    `config system sdwan` or `config system virtual-wan-link`.
    """
    _extract_sdwan_section(tree, config.sdwan_settings, "system sdwan")
    _extract_sdwan_section(tree, config.virtual_wan_links, "system virtual-wan-link")


def _extract_sdwan_section(
    tree: SectionIndex,
    destination: list[FGSDWANSettings],
    section_path: str,
) -> None:
    for source in iter_section_configs(
        tree,
        section_path,
    ):
        evaluation = evaluate_config(
            section_path,
            source.config,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGSDWANSettings,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects)

        sdwan = FGSDWANSettings(**attributes)

        for child in source.config.children:
            if child.name == "zone":
                sdwan.zones.extend(
                    _extract_zones(child)
                )

            elif child.name == "members":
                sdwan.members.extend(
                    _extract_members(child, section_path=f"{section_path} members")
                )

            elif child.name == "health-check":
                sdwan.health_checks.extend(
                    _extract_health_checks(child, section_path=f"{section_path} health-check")
                )

            elif child.name == "service":
                sdwan.services.extend(
                    _extract_services(child, section_path=f"{section_path} service")
                )

        destination.append(sdwan)


def _extract_zones(
    section: ConfigNode,
) -> list[FGSDWANZone]:
    result: list[FGSDWANZone] = []

    section_path = "system sdwan zone"

    for edit in section.edits:
        evaluation = evaluate_edit(
            section_path,
            edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGSDWANZone,
            name=edit.name,
        )

        result.append(
            FGSDWANZone(**attributes)
        )

    return result


def _extract_members(
    section: ConfigNode,
    *,
    section_path: str = "system sdwan members",
) -> list[FGSDWANMember]:
    result: list[FGSDWANMember] = []

    for edit in section.edits:
        evaluation = evaluate_edit(
            section_path,
            edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGSDWANMember,
        )

        # FortiGate source identity:
        #
        # config members
        #     edit <seq-num>
        #
        try:
            attributes["seq_num"] = int(
                edit.name
            )
        except ValueError:
            attributes["seq_num"] = None
            attributes["raw_extra"][
                "unparsed_seq_num"
            ] = edit.name

        result.append(
            FGSDWANMember(**attributes)
        )

    return result


def _extract_health_checks(
    section: ConfigNode,
    *,
    section_path: str = "system sdwan health-check",
) -> list[FGSDWANHealthCheck]:
    result: list[FGSDWANHealthCheck] = []

    for edit in section.edits:
        evaluation = evaluate_edit(
            section_path,
            edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGSDWANHealthCheck,
            name=edit.name,
            secret_flags={"password": "password_configured"},
        )

        sla_entries: list[FGSDWANHealthCheckSLA] = []
        for child in edit.children:
            if child.name != "sla":
                continue
            for sla_edit in child.edits:
                sla_eval = evaluate_edit(f"{section_path} sla", sla_edit)
                sla_attrs = source_model_kwargs(sla_eval, model_type=FGSDWANHealthCheckSLA, source_key=sla_edit.name)
                sla_attrs["health_check"] = edit.name
                try:
                    sla_attrs["id"] = int(sla_edit.name)
                except ValueError:
                    sla_attrs["id"] = None
                    sla_attrs["raw_extra"]["unparsed_id"] = sla_edit.name
                sla_entries.append(FGSDWANHealthCheckSLA(**sla_attrs))
        if sla_entries:
            attributes["sla"] = sla_entries

        result.append(
            FGSDWANHealthCheck(**attributes)
        )

    return result


def _extract_services(
    section: ConfigNode,
    *,
    section_path: str = "system sdwan service",
) -> list[FGSDWANService]:
    result: list[FGSDWANService] = []

    for edit in section.edits:
        evaluation = evaluate_edit(
            section_path,
            edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGSDWANService,
        )

        # FortiGate source identity:
        #
        # config service
        #     edit <id>
        #
        try:
            attributes["id"] = int(
                edit.name
            )
        except ValueError:
            attributes["id"] = None
            attributes["raw_extra"][
                "unparsed_id"
            ] = edit.name

        sla_groups = {}
        for child in edit.children:
            if child.name == "sla":
                for sla_edit in child.edits:
                    sla_groups.setdefault(sla_edit.name, []).append(sla_edit)
        for sla_name, sla_edits in sla_groups.items():
            sla_eval = evaluate_edit_sequence(f"{section_path} sla", sla_edits)
            sla_attrs = source_model_kwargs(sla_eval, model_type=FGSDWANServiceSLA, source_key=sla_name)
            sla_attrs["health_check"] = sla_name
            try:
                sla_attrs["id"] = int(sla_attrs["id"])
            except (KeyError, TypeError, ValueError):
                sla_attrs["id"] = None
                sla_attrs["raw_extra"]["unparsed_id"] = sla_name
            attributes.setdefault("sla", []).append(FGSDWANServiceSLA(**sla_attrs))

        result.append(
            FGSDWANService(**attributes)
        )

    return result
