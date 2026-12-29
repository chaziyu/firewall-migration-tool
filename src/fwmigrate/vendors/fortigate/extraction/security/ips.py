from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.common import (
    get_child_config,
    iter_grouped_section_edits,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.evaluation import (
    evaluate_edit,
    evaluate_edit_sequence,
)
from fwmigrate.vendors.fortigate.extraction.firewall.dos_policy import (
    _extract_anomalies,
)
from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_settings,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.security.config import FGSecurityConfig
from fwmigrate.vendors.fortigate.model.security.ips import (
    FGIPSDoSProfile,
    FGIPSExemptIP,
    FGIPSSensor,
    FGIPSSensorEntry,
    FGIPSSettings,
)
from fwmigrate.vendors.fortigate.nodes import ConfigNode


def extract_ips_dos_profiles(index: SectionIndex, config: FGSecurityConfig) -> None:
    ips_path = "ips DoS"
    for source, edits in iter_grouped_section_edits(index, ips_path):
        evaluation = evaluate_edit_sequence(ips_path, edits)
        attributes = source_model_kwargs(
            evaluation, model_type=FGIPSDoSProfile, name=source.edit.name, vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        anomalies = _extract_anomalies(edits, ips_path)
        if anomalies:
            attributes["anomalies"] = anomalies
        config.ips_dos_profiles.append(FGIPSDoSProfile(**attributes))




def extract_ips_sensors(
    index: SectionIndex,
    config: FGSecurityConfig,
) -> None:
    """Extract FortiGate IPS sensor source objects."""

    section_path = "ips sensor"

    for source in iter_section_edits(
        index,
        section_path,
    ):
        evaluation = evaluate_edit(
            section_path,
            source.edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGIPSSensor,
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        entries = get_child_config(
            source.edit,
            "entries",
        )

        if entries is not None:
            attributes["entries"] = _extract_entries(
                entries
            )

        config.ips_sensors.append(
            FGIPSSensor(**attributes)
        )


def _extract_entries(
    section: ConfigNode,
) -> list[FGIPSSensorEntry]:
    result: list[FGIPSSensorEntry] = []

    section_path = "ips sensor entries"

    for edit in section.edits:
        evaluation = evaluate_edit(
            section_path,
            edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGIPSSensorEntry, source_key=edit.name,
        )

        # FortiGate source identity:
        #
        # config entries
        #     edit <id>
        #
        try:
            attributes["id"] = int(edit.name)
        except ValueError:
            attributes["id"] = None
            attributes["raw_extra"][
                "unparsed_id"
            ] = edit.name

        exempt_ip = get_child_config(
            edit,
            "exempt-ip",
        )

        if exempt_ip is not None:
            attributes["exempt_ips"] = (
                _extract_exempt_ips(
                    exempt_ip
                )
            )

        result.append(
            FGIPSSensorEntry(**attributes)
        )

    return result


def _extract_exempt_ips(
    section: ConfigNode,
) -> list[FGIPSExemptIP]:
    result: list[FGIPSExemptIP] = []

    section_path = (
        "ips sensor entries exempt-ip"
    )

    for edit in section.edits:
        evaluation = evaluate_edit(
            section_path,
            edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGIPSExemptIP,
        )

        # FortiGate source identity:
        #
        # config exempt-ip
        #     edit <id>
        #
        try:
            attributes["id"] = int(edit.name)
        except ValueError:
            attributes["id"] = None
            attributes["raw_extra"][
                "unparsed_id"
            ] = edit.name

        result.append(
            FGIPSExemptIP(**attributes)
        )

    return result


def extract_ips_settings(index: SectionIndex, config: FGSecurityConfig) -> None:
    extract_settings(index, config, 'ips settings', 'ips_settings', FGIPSSettings)
