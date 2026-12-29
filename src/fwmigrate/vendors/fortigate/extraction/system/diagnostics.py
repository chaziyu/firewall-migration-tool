from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.primitives import (
    extract_named_or_numbered_edits,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.model.system.config import FGSystemConfig
from fwmigrate.vendors.fortigate.model.system.diagnostics import (
    FGAffinityInterrupt,
    FGOnDemandSniffer,
    FGSerialPort,
)


def extract_on_demand_sniffers(index: SectionIndex, config: FGSystemConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'firewall on-demand-sniffer', 'on_demand_sniffers', FGOnDemandSniffer)


def extract_affinity_interrupts(index: SectionIndex, config: FGSystemConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'system affinity-interrupt', 'affinity_interrupts', FGAffinityInterrupt, numeric_id=True)


def extract_serial_ports(index: SectionIndex, config: FGSystemConfig) -> None:
    extract_named_or_numbered_edits(index, config, 'system serial-port', 'serial_ports', FGSerialPort)
