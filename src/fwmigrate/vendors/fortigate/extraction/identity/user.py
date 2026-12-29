from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from fwmigrate.vendors.fortigate.extraction.common import (
    combine_source_edits,
    evaluate_edit,
    evaluate_edit_sequence,
    get_child_config,
    iter_grouped_section_edits,
    iter_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _extract_config_settings,
    _secret_present,
)
from fwmigrate.vendors.fortigate.model.identity.fsso import FGFSSOGroup
from fwmigrate.vendors.fortigate.model.identity.user import (
    FGGuestUser,
    FGLocalUser,
    FGUserGroup,
    FGUserGroupGuest,
    FGUserGroupMatch,
    FGUserSettings,
)
from fwmigrate.vendors.fortigate.nodes import (
    CommandNode,
    ConfigNode,
    UnknownCommandNode,
)


class UserConfig(Protocol):
    """Minimal destination required by user extraction."""

    local_users: list[FGLocalUser]
    user_groups: list[FGUserGroup]
    fsso_groups: list[FGFSSOGroup]


def extract_users(
    tree: SectionIndex,
    config: UserConfig,
) -> None:
    _extract_local_users(tree, config)
    _extract_user_groups(tree, config)
    _extract_fsso_groups(tree, config)


def _extract_fsso_groups(tree: SectionIndex, config: UserConfig) -> None:
    section_path = "user adgrp"
    for source, edits in iter_grouped_section_edits(tree, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)
        attributes = source_model_kwargs(
            evaluation,
            model_type=FGFSSOGroup,
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        config.fsso_groups.append(FGFSSOGroup(**attributes))


def _extract_local_users(
    tree: SectionIndex,
    config: UserConfig,
) -> None:
    section_path = "user local"

    for source, edits in iter_grouped_section_edits(
        tree,
        section_path,
    ):
        edit = combine_source_edits(edits)
        evaluation = evaluate_edit_sequence(section_path, edits)

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGLocalUser,
            name=source.edit.name,
            vdom=source.vdom,
            field_map={
                "tacacs+-server": "tacacs_server",
            },
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        secret_state = _secret_presence(
            edit.commands,
            {
                "passwd",
                "ppk-secret",
            },
        )

        attributes["password_configured"] = (
            secret_state["passwd"]
        )
        attributes["ppk_secret_configured"] = (
            secret_state["ppk-secret"]
        )

        _remove_secret_values(
            attributes,
            {
                "passwd",
                "ppk-secret",
            },
        )

        config.local_users.append(
            FGLocalUser(**attributes)
        )


def _extract_user_groups(
    tree: SectionIndex,
    config: UserConfig,
) -> None:
    section_path = "user group"

    for source, edits in iter_grouped_section_edits(
        tree,
        section_path,
    ):
        edit = combine_source_edits(edits)
        evaluation = evaluate_edit_sequence(section_path, edits)

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGUserGroup,
            name=source.edit.name,
            vdom=source.vdom,
            field_map={
                "member": "members",
            },
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        match = get_child_config(
            edit,
            "match",
        )

        if match is not None:
            attributes["matches"] = (
                _extract_group_matches(match)
            )

        guest = get_child_config(
            edit,
            "guest",
        )

        if guest is not None:
            attributes["guests"] = (
                _extract_group_guests(guest)
            )

        config.user_groups.append(
            FGUserGroup(**attributes)
        )


def _extract_group_matches(
    section: ConfigNode,
) -> list[FGUserGroupMatch]:
    result: list[FGUserGroupMatch] = []

    section_path = "user group match"

    for edit in section.edits:
        evaluation = evaluate_edit(
            section_path,
            edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGUserGroupMatch,
        )

        _set_structural_id(
            attributes,
            edit.name,
        )

        result.append(
            FGUserGroupMatch(**attributes)
        )

    return result


def _extract_group_guests(
    section: ConfigNode,
) -> list[FGUserGroupGuest]:
    result: list[FGUserGroupGuest] = []

    section_path = "user group guest"

    for edit in section.edits:
        evaluation = evaluate_edit(
            section_path,
            edit,
        )

        attributes = source_model_kwargs(
            evaluation,
            model_type=FGUserGroupGuest,
        )

        _set_structural_id(
            attributes,
            edit.name,
        )

        secret_state = _secret_presence(
            edit.commands,
            {
                "password",
            },
        )

        attributes["password_configured"] = (
            secret_state["password"]
        )

        _remove_secret_values(
            attributes,
            {
                "password",
            },
        )

        result.append(
            FGUserGroupGuest(**attributes)
        )

    return result


def _secret_presence(
    commands: Iterable[
        CommandNode | UnknownCommandNode
    ],
    fields: set[str],
) -> dict[str, bool]:
    """
    Evaluate secret configuration state without retaining secret values.
    """

    result = {
        field: False
        for field in fields
    }

    for command in commands:
        if isinstance(
            command,
            UnknownCommandNode,
        ):
            continue

        if command.key not in fields:
            continue

        operation = command.operation.lower()

        if operation == "unset":
            result[command.key] = False
        elif operation in {
            "set",
            "append",
        }:
            result[command.key] = True

    return result


def _remove_secret_values(
    attributes: dict,
    fields: set[str],
) -> None:
    """
    Ensure credential material cannot survive through raw_extra.
    """

    raw_extra = attributes.get("raw_extra")

    if not isinstance(raw_extra, dict):
        return

    for field in fields:
        raw_extra.pop(field, None)
        raw_extra.pop(
            field.replace("-", "_"),
            None,
        )


def _set_structural_id(
    attributes: dict,
    raw_id: str,
) -> None:
    try:
        attributes["id"] = int(raw_id)
    except ValueError:
        attributes["id"] = None
        attributes["raw_extra"][
            "unparsed_id"
        ] = raw_id


def _extract_guest_users(tree, config):
    path = "user guest"
    for source in iter_section_edits(tree, path):
        evaluation = evaluate_edit(path, source.edit)
        values = source_model_kwargs(evaluation, model_type=FGGuestUser, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
        values["id"] = source.edit.name
        values["password_configured"] = _secret_present(source.edit, "password")
        values["raw_extra"].pop("password", None)
        config.identity.guest_users.append(FGGuestUser(**values))


def _extract_selected_user_settings(tree, config):
    _extract_config_settings(tree, config, 'user setting', 'user_settings', FGUserSettings)
