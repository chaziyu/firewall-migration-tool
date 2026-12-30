"""Neutral FortiGate reporting projections shared by Web and Excel adapters."""

from __future__ import annotations

from .evidence import (
    classify_source_evidence,
    diagnostic_inventory_rows,
    source_evidence,
)
from .firewall import policy_decision, policy_positions
from .nat import policy_nat_entries, policy_nat_review
from .network import (
    sdwan_health_values,
    sdwan_member_labels,
    sdwan_member_values,
    sdwan_rule_values,
)
from .objects import address_report_records, address_value
from .system import (
    email_alert_records,
    fctems_configuration_state,
    fctems_inventory_counts,
    replacement_message_rows,
)
from .topology import sdwan_topology_rows
from .vpn import credential_presence

__all__ = [
    "address_report_records",
    "address_value",
    "classify_source_evidence",
    "credential_presence",
    "diagnostic_inventory_rows",
    "email_alert_records",
    "fctems_configuration_state",
    "fctems_inventory_counts",
    "policy_decision",
    "policy_nat_entries",
    "policy_nat_review",
    "policy_positions",
    "replacement_message_rows",
    "sdwan_health_values",
    "sdwan_member_labels",
    "sdwan_member_values",
    "sdwan_rule_values",
    "sdwan_topology_rows",
    "source_evidence",
]
