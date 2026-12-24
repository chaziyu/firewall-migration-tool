# Objects enhancement baseline

## Repository and regression snapshot

- Baseline revision: `99835c1cca545699383b26498cb9ea7743f86508` (`main`, clean at start of work).
- Baseline Python source-reporting tests: 127 passed across the FortiGate, Palo Alto, and web report targets.
- Baseline frontend suite: 183 passed. The runner printed a Vite WebSocket warning that port 24678 was already in use; tests still passed.
- Reusable sanitized examples: `tests/fixtures/example_fortigate.conf` and `tests/fixtures/example_palo_alto.xml`.
- No customer firewall configuration was available or added as a fixture.

## Baseline limits

The initial checkout did not have recorded parse, extraction, preview, deferred-load, Excel FAST/FULL, memory, or frontend interaction timings. No pre-change benchmark or conversion-output artifact was available, so this baseline does not establish a performance delta. The example configurations are regression inputs, not representative large-device workloads.

Use the Python and frontend test/build commands in `AGENTS.md` for regression checks. Record same-machine repeated measurements separately before using the plan's proposed performance thresholds as an acceptance result.
