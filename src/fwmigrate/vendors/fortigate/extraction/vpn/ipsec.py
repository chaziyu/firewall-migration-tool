from __future__ import annotations

from typing import Protocol

from fwmigrate.vendors.fortigate.extraction.common import (
    evaluate_edit_sequence,
    iter_grouped_section_edits,
    source_model_kwargs,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.vpn.ipsec import (
    FGIPsecPhase1,
    FGIPsecPhase2,
    FGIPsecPolicyPhase1,
    FGIPsecPolicyPhase2,
)
from fwmigrate.vendors.fortigate.nodes import CommandNode

_PHASE1_SECRET_FIELDS = {
    "psksecret",
    "psksecret-remote",
    "ppk-secret",
    "authpasswd",
    "group-authentication-secret",
}


class VPNConfig(Protocol):
    """Minimal destination required by IPsec extraction."""

    ipsec_phase1: list[FGIPsecPhase1]
    ipsec_policy_phase1: list[FGIPsecPolicyPhase1]
    ipsec_phase2: list[FGIPsecPhase2]
    ipsec_policy_phase2: list[FGIPsecPolicyPhase2]


def extract_vpn(
    tree: SectionIndex,
    config: VPNConfig,
) -> None:
    """Extract FortiGate route-based IPsec source objects."""

    _extract_phase1(tree, config)
    _extract_phase1(
        tree, config, section_path="vpn ipsec phase1",
        model_type=FGIPsecPolicyPhase1, destination="ipsec_policy_phase1",
    )
    _extract_phase2(tree, config)
    _extract_phase2(
        tree, config, section_path="vpn ipsec phase2",
        model_type=FGIPsecPolicyPhase2, destination="ipsec_policy_phase2",
    )


def _extract_phase1(
    tree: SectionIndex,
    config: VPNConfig,
    *,
    section_path: str = "vpn ipsec phase1-interface",
    model_type=FGIPsecPhase1,
    destination: str = "ipsec_phase1",
) -> None:
    for source, edits in iter_grouped_section_edits(tree, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)

        attributes = source_model_kwargs(
            evaluation,
            model_type=model_type,
            review_keys=(
                "mode-cfg", "eap", "eap-identity", "xauthtype",
                "authusrgrp", "ipv4-start-ip", "ipv4-end-ip", "ipv4-split-include",
                "ipv4-split-exclude", "dns-mode", "npu-offload", "peertype",
                "net-device", "transport",
            ),
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        secret_state = _evaluate_secret_state(
            (command for edit in edits for command in edit.commands),
        )

        # Secret values must never be retained in raw_extra.
        raw_extra = attributes.get(
            "raw_extra",
            {},
        )

        for key in _PHASE1_SECRET_FIELDS:
            for spelling in (key, f"unparsed_{key}", f"unsupported_append_{key}"):
                raw_extra.pop(spelling, None)

        attributes["raw_extra"] = raw_extra

        # Preserve only whether a credential was configured.
        psk_states = (secret_state["psksecret"], secret_state["psksecret-remote"])
        attributes["psk_configured"] = (
            True if True in psk_states else False if False in psk_states else None
        )

        attributes["ppk_secret_configured"] = (
            secret_state["ppk-secret"]
        )

        attributes["auth_password_configured"] = (
            secret_state["authpasswd"]
        )

        attributes[
            "group_authentication_secret_configured"
        ] = secret_state[
            "group-authentication-secret"
        ]

        getattr(config, destination).append(model_type(**attributes))


def _extract_phase2(
    tree: SectionIndex,
    config: VPNConfig,
    *,
    section_path: str = "vpn ipsec phase2-interface",
    model_type=FGIPsecPhase2,
    destination: str = "ipsec_phase2",
) -> None:
    for source, edits in iter_grouped_section_edits(tree, section_path):
        evaluation = evaluate_edit_sequence(section_path, edits)

        attributes = source_model_kwargs(
            evaluation,
            model_type=model_type,
            review_keys=("keepalive",),
            name=source.edit.name,
            vdom=source.vdom,
            source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)

        getattr(config, destination).append(model_type(**attributes))


def _evaluate_secret_state(
    commands,
) -> dict[str, bool | None]:
    """
    Track only whether sensitive Phase-1 fields are configured.

    Secret values themselves are never returned or stored.
    None means absent; False means explicitly unset.

    State follows FortiGate source order:

        set secret ...
        unset secret

    results in False.
    """

    state = {
        key: None
        for key in _PHASE1_SECRET_FIELDS
    }

    for command in commands:
        if not isinstance(
            command,
            CommandNode,
        ):
            continue

        key = command.key

        if key not in state:
            continue

        operation = command.operation.lower()

        if operation in {
            "set",
            "append",
        }:
            state[key] = True

        elif operation == "unset":
            state[key] = False

    return state
