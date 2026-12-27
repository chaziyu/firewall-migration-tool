# Unified Offline Conversion Architecture

This package implements a single, support-first, scope-aware offline conversion engine shared by all six supported directional firewall conversion pairs without introducing a vendor-neutral firewall IR.

## Supported conversion pairs

- `fortigate_to_palo_alto` (FortiGate → PAN-OS 11.1 `.set`)
- `palo_alto_to_fortigate` (PAN-OS → FortiGate 7.4.6 Central NAT `.conf`)
- `cisco_asa_to_fortigate` (Cisco ASA → FortiGate 7.4.6 Central NAT `.conf`)
- `cisco_asa_to_palo_alto` (Cisco ASA → PAN-OS 11.1 `.set`)
- `checkpoint_to_fortigate` (Check Point R81 → FortiGate 7.4.6 Central NAT `.conf`)
- `checkpoint_to_palo_alto` (Check Point R81 → PAN-OS 11.1 `.set`)

All pairs produce **offline candidate exports** (`offline_only=True`, `offline_candidate=True`, `destination_verified=False`). Read Config and source reporting remain independent of conversion.

## Shared implementation

- `engine.py` owns execution, revision checks and retained exports.
- `contracts.py` defines capabilities, units, output and sessions.
- `registry.py` and `builtin.py` register the six directional providers.
- `dependencies.py` orders capabilities and selects relevant options.
- `cache.py` bounds session-isolated unit, assembled-output and session storage.
- `artifact.py` supplies canonical fingerprints and command digests.
- Pair packages own semantic planning, validation and rendering.

See [migration architecture](../../../docs/architecture/migration.md) for the pipeline, API and CLI contracts.
