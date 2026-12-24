"""Parse explicit HA fields from archived CLI output."""

from fwmigrate.tsf.readable_logs import redact

_VALUES = {
    "State": ("active-primary", "active-secondary", "non-functional", "active", "passive",
              "initial", "suspended", "tentative", "unknown", "disabled"),
    "Running Configuration": ("not synchronized", "synchronized", "synchronizing", "unknown"),
    "State Synchronization Status": ("in progress", "complete", "incomplete", "unknown"),
    "Connection status": ("up", "down", "unknown"),
    "Mode": ("active-passive", "active-active"),
}


def ha_value(label: str, value: str) -> tuple[str, str] | None:
    """Keep a recognized value and its optional state description separately."""
    folded = value.strip().casefold()
    for token in _VALUES.get(label, ()):
        if folded == token:
            return value.strip(), ""
        if label == "State" and folded.startswith(token + " "):
            original = value.strip()
            return original[:len(token)], redact(original[len(token):].strip())[:300]
    return None
