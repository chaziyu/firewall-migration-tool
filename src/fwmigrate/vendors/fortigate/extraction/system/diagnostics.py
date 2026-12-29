from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.selected_sections.shared import (
    _simple_edits,
)
from fwmigrate.vendors.fortigate.model.system.diagnostics import (
    FGAffinityInterrupt,
    FGOnDemandSniffer,
    FGSerialPort,
)


def _extract_selected_on_demand_sniffers(tree, config):
    _simple_edits(tree, config, 'firewall on-demand-sniffer', 'on_demand_sniffers', FGOnDemandSniffer)


def _extract_selected_affinity_interrupts(tree, config):
    _simple_edits(tree, config, 'system affinity-interrupt', 'affinity_interrupts', FGAffinityInterrupt, numeric_id=True)


def _extract_selected_serial_ports(tree, config):
    _simple_edits(tree, config, 'system serial-port', 'serial_ports', FGSerialPort)
