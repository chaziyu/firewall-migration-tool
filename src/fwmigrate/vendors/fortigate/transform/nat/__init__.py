"""FortiGate source NAT transformation interface."""
from .models import NATDiagnostic, NATDiagnosticCode, NormalizedSourceNAT, NormalizedCentralSNAT, _InterfaceAddressResult, with_diagnostics
from .mode import nat_modes
from .central_snat import transform_central_nat
from .policy_snat import transform_nat, _pool_nat, _interface_nat
from .translation import (
    _enabled, _explicitly_disabled, _interface_address, _pool_address,
    _preview_source_value, _sdwan_zone_interface_index, build_sdwan_settings_index,
)

__all__ = [
    "NATDiagnostic", "NATDiagnosticCode", "NormalizedSourceNAT", "NormalizedCentralSNAT", "nat_modes", "transform_nat",
    "transform_central_nat", "_InterfaceAddressResult", "_pool_nat", "_interface_nat",
    "_enabled", "_explicitly_disabled", "_interface_address", "_pool_address",
    "_preview_source_value", "_sdwan_zone_interface_index", "build_sdwan_settings_index", "with_diagnostics",
]
