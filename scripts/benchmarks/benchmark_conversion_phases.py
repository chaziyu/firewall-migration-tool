"""Measure conversion cache behavior using synthetic production-pair fixtures."""
from dataclasses import replace
import json
from pathlib import Path
import sys
from time import perf_counter
import tracemalloc
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from fwmigrate.conversion.cache import ConversionCache
from fwmigrate.conversion.engine import ConversionEngine
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from tests.support.conversion import (
    FIXTURES, FG_VALID_MAPPINGS, SAMPLE_ASA, cp_bundle, conversion_entry,
)
from tests.support.web import complete_checkpoint_scope


def main():
    register_builtin_conversion_pairs()
    register_builtin_source_reporters()
    cp = json.dumps(complete_checkpoint_scope(cp_bundle())).encode()
    cases = [
        ("fortigate_to_palo_alto", "fortigate", (FIXTURES / "fortigate/palo_alto_mvp.conf").read_bytes(),
         FG_VALID_MAPPINGS, {next(iter(FG_VALID_MAPPINGS)): "vsys2"}),
        ("palo_alto_to_fortigate", "palo_alto", (FIXTURES / "palo_alto/fortigate_conversion.xml").read_bytes(),
         {"interfaces": {"ethernet1/1": "port1"}}, {"interfaces": {"ethernet1/1": "port9"}}),
        ("cisco_asa_to_fortigate", "cisco_asa", SAMPLE_ASA,
         {"interface_mapping": {"inside": "port1", "outside": "port2"}}, {"interface_mapping": {"inside": "port9"}}),
        ("cisco_asa_to_palo_alto", "cisco_asa", SAMPLE_ASA,
         {"interface_mapping": {"inside": "ethernet1/1", "outside": "ethernet1/2"}},
         {"interface_mapping": {"inside": "ethernet1/9"}}),
        ("checkpoint_to_fortigate", "checkpoint", cp,
         {"interface_mapping": {"eth0": "port1", "eth1": "port2"}, "zone_mapping": {"eth0": "trust", "eth1": "untrust"}},
         {"interface_mapping": {"eth0": "port9"}}),
        ("checkpoint_to_palo_alto", "checkpoint", cp,
         {"interface_mapping": {"eth0": "ethernet1/1", "eth1": "ethernet1/2"}, "zone_mapping": {"eth0": "trust", "eth1": "untrust"}},
         {"interface_mapping": {"eth0": "ethernet1/9"}}),
    ]
    for pair, vendor, raw, opts, edit in cases:
        entry = conversion_entry(vendor, raw, "synthetic")
        engine = ConversionEngine(cache=ConversionCache())
        provider = engine.registry.get_pair(pair).load_provider()
        counts = {"resolve": 0, "finalize": 0, "handlers": 0}
        caps = provider.capabilities()
        def wrap(fn, key):
            def counted(*args, **kwargs):
                counts[key] += 1
                return fn(*args, **kwargs)
            return counted
        wrapped = tuple(replace(c, handler=wrap(c.handler, "handlers")) for c in caps)
        def measure(name, fn):
            before = counts.copy()
            start = perf_counter()
            result = fn()
            print(json.dumps({"pair": pair, "operation": name, "ms": round((perf_counter()-start)*1000, 2),
                "calls": {k: counts[k]-before[k] for k in counts}, "retained_bytes": engine.cache.approx_bytes(),
                "peak_bytes": tracemalloc.get_traced_memory()[1]}), flush=True)
            return result
        tracemalloc.start()
        with (patch.object(provider, "capabilities", return_value=wrapped),
              patch.object(provider, "resolve_context", side_effect=wrap(provider.resolve_context, "resolve")),
              patch.object(provider, "finalize", side_effect=wrap(provider.finalize, "finalize"))):
            first = measure("cold", lambda: engine.convert(entry, pair_id=pair, options=opts))
            measure("warm", lambda: engine.convert(entry, pair_id=pair, options=opts))
            measure("unchanged_update", lambda: engine.update(first.conversion_id, expected_revision=first.revision))
            measure("configuration_read", lambda: engine.get_result(first.conversion_id))
            measure("cli_read", lambda: json.dumps(engine.get_output(first.conversion_id, expected_revision=first.revision).commands))
            measure("native_export", lambda: engine.export(first.conversion_id, expected_revision=first.revision))
            measure("zip_export", lambda: engine.export(first.conversion_id, expected_revision=first.revision, export_format="bundle"))
            eviction = ConversionCache(max_sessions=1)
            eviction.put_session(first)
            measure("session_eviction", lambda: eviction.put_session(replace(first, conversion_id="eviction-test")))
            assert eviction.get_session(first.conversion_id) is None
            engine.clear_all()
            part = engine.convert(entry, pair_id=pair, scope="objects", options=opts)
            expanded = measure("scope_expansion", lambda: engine.update(part.conversion_id, expected_revision=1, entry=entry, scope="full"))
            assert first.output.command_text == expanded.output.command_text
            changed = measure("mapping_update", lambda: engine.update(expanded.conversion_id, expected_revision=2, entry=entry, options=edit))
            if changed:
                key = next(iter(edit))
                val = next(iter(edit[key])) if isinstance(edit[key], dict) else None
                restore = {key: {val: opts.get(key, {}).get(val)}} if val else {key: opts.get(key)}
                restored = measure("restoration", lambda: engine.update(changed.conversion_id, expected_revision=3, entry=entry, options=restore))
                clean = ConversionEngine().convert(entry, pair_id=pair, options=opts)
                assert restored.output.command_text == clean.output.command_text
                measure("export", lambda: engine.export(restored.conversion_id, expected_revision=restored.revision))
                automatic = measure("reset_to_automatic", lambda: engine.update(
                    restored.conversion_id, expected_revision=restored.revision, entry=entry,
                    options={key: None for key in opts},
                ))
                clean_automatic = ConversionEngine().convert(entry, pair_id=pair)
                assert automatic.output.command_text == clean_automatic.output.command_text
        tracemalloc.stop()


if __name__ == "__main__":
    main()
