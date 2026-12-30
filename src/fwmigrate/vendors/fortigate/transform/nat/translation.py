from __future__ import annotations

from ipaddress import ip_address, ip_interface
from ...model.network.interface import FGInterface
from ...model.nat.ip_pool import FGIPPool
from ...model.config import FortiGateConfig
from ...relationships.topology.sdwan import build_sdwan_settings_index, resolve_sdwan_member_zone
from ...relationships.topology.context import TopologyBuildContext
from .models import NATDiagnostic, NATDiagnosticCode, _InterfaceAddressResult

def _explicitly_disabled(value: str | None) -> bool:
    return isinstance(value, str) and value.strip().lower() in {"disable", "disabled", "no", "0"}

def _interface_address(
    interface: FGInterface,
) -> _InterfaceAddressResult:
    if (
        interface.mode
        and interface.mode.lower()
        in {
            "dhcp",
            "pppoe",
        }
    ):
        return _InterfaceAddressResult(
            address=None,
            diagnostic=NATDiagnostic(
                code=NATDiagnosticCode.RUNTIME_DYNAMIC_ADDRESS,
                message=(
                    f"Outgoing interface {interface.name!r} uses "
                    f"dynamic addressing mode {interface.mode.lower()!r}; "
                    "interface-address SNAT is runtime-dependent."
                ),
                field="mode",
                target=interface.name,
            ),
        )

    if not interface.ip or not interface.ip.strip():
        return _InterfaceAddressResult(
            address=None,
            diagnostic=NATDiagnostic(
                code=NATDiagnosticCode.EGRESS_IP_MISSING,
                message=(
                    f"Outgoing interface {interface.name!r} has no "
                    "explicitly configured IPv4 address; "
                    "interface-address SNAT cannot be derived."
                ),
                field="ip",
                target=interface.name,
            ),
        )

    raw = interface.ip.strip()

    # FortiGate source forms commonly include:
    #
    # 192.0.2.1 255.255.255.0
    # 192.0.2.1/24
    first = raw.split()[0]

    try:
        address = ip_interface(first).ip if "/" in first else ip_address(first)
        if address.version != 4 or address.is_unspecified:
            return _InterfaceAddressResult(
                None,
                NATDiagnostic(
                    code=NATDiagnosticCode.EGRESS_IP_UNUSABLE,
                    message=f"Outgoing interface {interface.name!r} has no usable static IPv4 address.",
                    field="ip",
                    target=interface.name,
                ),
            )
        return _InterfaceAddressResult(str(address), None)

    except ValueError:
        return _InterfaceAddressResult(
            address=None,
            diagnostic=NATDiagnostic(
                code=NATDiagnosticCode.EGRESS_IP_INVALID,
                message=(
                    f"Outgoing interface {interface.name!r} has an explicit "
                    "'ip' value that could not be parsed as a static IPv4 "
                    "address; interface-address SNAT cannot be derived. "
                    f"Source value: {_preview_source_value(raw)!r}."
                ),
                field="ip",
                target=interface.name,
            ),
        )

def _preview_source_value(
    value: str,
    *,
    max_length: int = 120,
) -> str:
    preview = " ".join(value.split())
    if len(preview) <= max_length:
        return preview
    return f"{preview[:max_length - 3]}..."

def _pool_address(
    pool: FGIPPool,
) -> str | None:
    if (
        pool.startip
        and pool.endip
    ):
        try:
            start, end = ip_address(pool.startip), ip_address(pool.endip)
        except ValueError:
            return None
        if start.version != 4 or end.version != 4 or start.is_unspecified or int(start) > int(end):
            return None
        return str(start) if start == end else f"{start}-{end}"

    return None

def _sdwan_zone_interface_index(
    config: FortiGateConfig,
    topology_context: TopologyBuildContext | None = None,
) -> dict[tuple[str, str], tuple[str, ...]]:
    grouped: dict[tuple[str, str], list[str]] = {}

    for sdwan in config.network.sdwan_settings:
        settings_index = (
            topology_context.sdwan_index(sdwan)
            if topology_context is not None
            else build_sdwan_settings_index(sdwan)
        )
        for member in sdwan.members:
            zone, resolution = resolve_sdwan_member_zone(sdwan, member, index=settings_index)
            name = member.zone or (zone if resolution == "Default" else None)
            if not name or not member.interface:
                continue

            grouped.setdefault(
                (sdwan.vdom, name),
                [],
            ).append(member.interface)

    return {
        key: tuple(interfaces)
        for key, interfaces in grouped.items()
    }

def _enabled(
    value: str | None,
) -> bool:
    return (
        value or ""
    ).lower() == "enable"
