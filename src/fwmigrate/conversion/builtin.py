"""Single registration entry point for all six built-in offline conversion pairs."""

from __future__ import annotations

from .registry import PairRegistration, conversion_pairs

_BUILTIN_PAIRS: tuple[PairRegistration, ...] = (
    PairRegistration(
        pair_id="checkpoint_to_fortigate",
        source_vendor="checkpoint",
        target_vendor="fortigate",
        display_name="Check Point R81 to FortiGate",
        target_version="7.4.6",
        supported_formats=("conf", "cli"),
        output_filename="fortigate_config.conf",
        trailing_newline=True,
        partial_suffix=True,
        provider_module="fwmigrate.conversion.checkpoint_to_fortigate.capabilities",
        provider_class="CheckPointToFortiGateProvider",
    ),
    PairRegistration(
        pair_id="checkpoint_to_palo_alto",
        source_vendor="checkpoint",
        target_vendor="palo_alto",
        display_name="Check Point R81 to Palo Alto PAN-OS",
        target_version="11.1",
        supported_formats=("set",),
        output_filename="palo_alto_config.set",
        trailing_newline=True,
        partial_suffix=True,
        provider_module="fwmigrate.conversion.checkpoint_to_palo_alto.capabilities",
        provider_class="CheckPointToPaloAltoProvider",
    ),
    PairRegistration(
        pair_id="cisco_asa_to_fortigate",
        source_vendor="cisco_asa",
        target_vendor="fortigate",
        display_name="Cisco ASA to FortiGate",
        target_version="7.4.6",
        supported_formats=("conf", "cli"),
        output_filename="fortigate_config.conf",
        trailing_newline=True,
        partial_suffix=True,
        provider_module="fwmigrate.conversion.cisco_asa_to_fortigate.capabilities",
        provider_class="CiscoASAToFortiGateProvider",
    ),
    PairRegistration(
        pair_id="cisco_asa_to_palo_alto",
        source_vendor="cisco_asa",
        target_vendor="palo_alto",
        display_name="Cisco ASA to Palo Alto PAN-OS",
        target_version="11.1",
        supported_formats=("set",),
        output_filename="palo_alto_config.set",
        trailing_newline=True,
        partial_suffix=True,
        provider_module="fwmigrate.conversion.cisco_asa_to_palo_alto.capabilities",
        provider_class="CiscoASAToPaloAltoProvider",
    ),
    PairRegistration(
        pair_id="fortigate_to_palo_alto",
        source_vendor="fortigate",
        target_vendor="palo_alto",
        display_name="FortiGate to Palo Alto PAN-OS",
        target_version="11.1",
        supported_formats=("set",),
        output_filename="palo_alto_config.set",
        trailing_newline=False,
        partial_suffix=True,
        provider_module="fwmigrate.conversion.fortigate_to_palo_alto.capabilities",
        provider_class="FortiGateToPaloAltoProvider",
    ),
    PairRegistration(
        pair_id="palo_alto_to_fortigate",
        source_vendor="palo_alto",
        target_vendor="fortigate",
        display_name="Palo Alto PAN-OS to FortiGate",
        target_version="7.4.6",
        supported_formats=("cli", "conf"),
        output_filename="fortigate_config.conf",
        trailing_newline=False,
        partial_suffix=False,
        provider_module="fwmigrate.conversion.palo_alto_to_fortigate.capabilities",
        provider_class="PaloAltoToFortiGateProvider",
    ),
)


def register_builtin_conversion_pairs() -> None:
    for pair in _BUILTIN_PAIRS:
        if not conversion_pairs.has_pair(pair.pair_id):
            conversion_pairs.register(pair)


__all__ = ["register_builtin_conversion_pairs"]
