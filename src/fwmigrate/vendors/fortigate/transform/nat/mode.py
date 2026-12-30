from __future__ import annotations

from ...relationships.references.scope import owned_vdom

def nat_modes(config, effective_values=()):
    """Resolve VDOM settings using explicit values and documented defaults."""
    candidates = {}
    for item in effective_values:
        if item.kind == "system_settings":
            candidates.setdefault((item.vdom, item.field), []).append(item.value)
    defaults = {key: values[0] for key, values in candidates.items() if len(values) == 1}
    grouped = {}
    for row in config.system.system_settings:
        if (scope := owned_vdom(row)) is not None:
            grouped.setdefault(scope, []).append(row)
    modes = {}
    for scope, rows in grouped.items():
        if len(rows) != 1:
            continue
        row = rows[0]
        ngfw_mode = row.ngfw_mode if row.ngfw_mode is not None else defaults.get((scope, "ngfw_mode"))
        central_nat = row.central_nat if row.central_nat is not None else defaults.get((scope, "central_nat"))
        if ngfw_mode == "policy-based":
            modes[scope] = "Central NAT"
        elif central_nat == "enable" and ngfw_mode in {None, "profile-based"}:
            modes[scope] = "Central NAT"
        elif central_nat == "disable" and ngfw_mode == "profile-based":
            modes[scope] = "Policy NAT"
    return modes
