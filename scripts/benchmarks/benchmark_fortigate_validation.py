"""Measure validation, analysis and issue lookup on synthetic FortiGate inputs."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
from time import perf_counter
import tracemalloc
from unittest.mock import patch

from scripts.benchmarks.fortigate_validation_snapshot import DEFAULT_CASES, ROOT, sources


def environment() -> dict:
    from scripts.build.build_native_exts import native_extension_modules
    from scripts.build.build_wasm_exts import PYODIDE_VERSION
    import importlib.util

    modules = {}
    for name in native_extension_modules():
        spec = importlib.util.find_spec(name)
        path = Path(spec.origin) if spec and spec.origin else None
        modules[name] = hashlib.sha256(path.read_bytes()).hexdigest() if path and path.is_file() else None
    try:
        node = subprocess.check_output(['node', '--version'], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        node = None
    return {'node': node, 'pyodide': PYODIDE_VERSION, 'native_mode': os.getenv('FWMIGRATE_NATIVE_MODE', 'auto'),
            'hash_seed': os.getenv('PYTHONHASHSEED'), 'native_module_sha256': modules}


def measure(operation, warmup: int, repeat: int) -> dict:
    for _ in range(warmup):
        operation()
    samples = []
    for _ in range(repeat):
        start = perf_counter()
        operation()
        samples.append((perf_counter() - start) * 1000)
    tracemalloc.start()
    try:
        operation()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    try:
        import psutil
        rss = psutil.Process().memory_info().rss
    except (ImportError, OSError):
        rss = None
    return {'median_ms': statistics.median(samples), 'p95_ms': sorted(samples)[min(repeat - 1, int(.95 * repeat))],
            'samples_ms': samples, 'python_heap_peak_bytes': peak, 'process_rss_bytes': rss}


def work_counts(source: str) -> dict:
    from fwmigrate.vendors.fortigate import derived, source_report
    from fwmigrate.vendors.fortigate.validation.rules import source as source_rules

    targets = [(source_report, 'validate_config'), (source_report, 'build_derived_views'),
               (source_rules, 'build_typed_source_inventory'), (source_rules, 'build_typed_source_identity_index')]
    targets += [(derived, name) for name in ('build_reference_index', 'build_topology_context',
                'build_relationship_context', 'build_interface_topology', 'build_managed_switch_topology',
                'collect_broken_references', 'build_transformation_context', 'derive_effective_values',
                'transform_services', 'transform_nat', 'transform_central_nat', 'normalize_vpn_phase2')]
    with ExitStack() as stack:
        mocks = {name: stack.enter_context(patch.object(module, name, wraps=getattr(module, name)))
                 for module, name in targets}
        source_report.FortiGateSourceReporter().analyze_source(source)
        return {name: mock.call_count for name, mock in mocks.items()}


def capture(names: tuple[str, ...], warmup: int, repeat: int) -> dict:
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    from fwmigrate.vendors.fortigate.validation.index import ValidationIssueIndex
    from fwmigrate.vendors.fortigate.validation.validator import validate_config

    reporter = FortiGateSourceReporter()
    cases = {}
    for name, source in sources(ROOT, names).items():
        start = perf_counter()
        analysis = reporter.analyze_source(source)
        first_analysis_ms = (perf_counter() - start) * 1000
        config = analysis.extracted.config
        index = ValidationIssueIndex(analysis.validation)
        first = next((i for i in analysis.validation.issues if i.object_name is not None), None)
        def lookup():
            return index.issues_for(first.vdom, (first.object_name,)) if first else index.issues_for('root', ())
        cold = subprocess.run([sys.executable, '-m', 'scripts.benchmarks.benchmark_fortigate_validation',
                               '--cold-case', name], check=True, capture_output=True, text=True)
        cases[name] = {
            'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
            'cold_analysis_ms': json.loads(cold.stdout)['analysis_ms'],
            'first_analysis_ms': first_analysis_ms,
            'issue_count': len(analysis.validation.issues), 'work_counts': work_counts(source),
            'validation_prepared': measure(lambda: validate_config(config, derived=analysis.derived), warmup, repeat),
            'analysis_repeated': measure(lambda: reporter.analyze_source(source), warmup, repeat),
            'index_build': measure(lambda: ValidationIssueIndex(analysis.validation), warmup, repeat),
            'index_lookup': measure(lookup, warmup, repeat),
        }
    return {'schema_version': 1, 'python': sys.version, 'platform': platform.platform(), 'environment': environment(),
            'warmup': warmup, 'repeat': repeat, 'cases': cases}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures', nargs='+', default=list(DEFAULT_CASES))
    parser.add_argument('--warmup', type=int, default=2)
    parser.add_argument('--repeat', type=int, default=7)
    parser.add_argument('--captures', type=int, default=2)
    parser.add_argument('--cold-case', help=argparse.SUPPRESS)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--compare', type=Path)
    args = parser.parse_args()
    if args.cold_case:
        from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
        source = sources(ROOT, (args.cold_case,))[args.cold_case]
        start = perf_counter()
        FortiGateSourceReporter().analyze_source(source)
        print(json.dumps({'analysis_ms': (perf_counter() - start) * 1000}))
        return
    if args.warmup < 0 or args.repeat < 3 or args.captures < 1:
        parser.error('warmup must be nonnegative, repeat at least 3 and captures positive')
    result = capture(tuple(args.fixtures), args.warmup, args.repeat)
    result['additional_captures'] = [capture(tuple(args.fixtures), args.warmup, args.repeat)
                                     for _ in range(args.captures - 1)]
    if args.compare:
        baseline = json.loads(args.compare.read_text(encoding='utf-8'))
        result['comparison'] = {}
        for name, case in result['cases'].items():
            previous = baseline['cases'][name]
            if previous['source_sha256'] != case['source_sha256']:
                raise SystemExit('Fixture hash differs: ' + name)
            result['comparison'][name] = {metric: (case[metric]['median_ms'] / previous[metric]['median_ms'] - 1) * 100
                for metric in ('validation_prepared', 'analysis_repeated', 'index_build', 'index_lookup')}
    payload = json.dumps(result, indent=2) + '\n'
    if args.output:
        args.output.write_text(payload, encoding='utf-8')
    else:
        print(payload, end='')


if __name__ == '__main__':
    main()
