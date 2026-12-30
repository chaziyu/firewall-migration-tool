"""FortiGate VPN semantic transformation interface."""
from .models import NormalizedVPNPhase2, VPNSelectorIssue, VPNTransformResult
from .ipsec import normalize_vpn_phase2
from .selectors import _selector_range, _group_to_ranges, _address_to_range, _subnet_to_range
from .ssl_vpn import build_ssl_vpn_observations

__all__ = [
    "NormalizedVPNPhase2", "VPNSelectorIssue", "VPNTransformResult", "normalize_vpn_phase2",
    "build_ssl_vpn_observations", "_selector_range", "_group_to_ranges",
    "_address_to_range", "_subnet_to_range",
]
