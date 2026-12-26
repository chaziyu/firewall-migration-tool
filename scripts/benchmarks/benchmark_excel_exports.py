"""Measure warmed Excel exports, pipeline allocations and process RSS per case.

Examples:
  python -m scripts.benchmarks.benchmark_excel_exports --vendor all --measure-memory
  python -m scripts.benchmarks.benchmark_excel_exports --vendor fortigate --workload wrapped --scale 5
  OPENPYXL_LXML=False python -m scripts.benchmarks.benchmark_excel_exports --vendor all
  python -m scripts.benchmarks.benchmark_excel_exports --vendor fortigate --http --concurrency 4 --read-delay-ms 10

Fixtures and generated source are synthetic. Output contains metrics, never source
values. Each vendor/profile case runs in a fresh child process. Tracemalloc measures
an additional complete pipeline pass, excluding imports and the existing input
string. RSS includes the process, input, warmups, timed passes and memory pass.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
from copy import deepcopy
from dataclasses import asdict, is_dataclass
import gc
import hashlib
import io
import json
import math
import os
import platform
from pathlib import Path
import statistics
import subprocess
import sys
import threading
from time import perf_counter, process_time, sleep
import tracemalloc
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


FIXTURES = {
    'fortigate': None,
    'palo_alto': 'palo_alto/integrated_panorama.xml',
    'cisco_asa': None,
    'cisco_ftd': None,
    'juniper_srx': None,
    'checkpoint': None,
}


def peak_rss_bytes():
    try:
        import resource
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak if sys.platform == 'darwin' else peak * 1024
    except ImportError:
        if os.name != 'nt':
            return None
        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ('cb', ctypes.c_ulong), ('PageFaultCount', ctypes.c_ulong),
                ('PeakWorkingSetSize', ctypes.c_size_t), ('WorkingSetSize', ctypes.c_size_t),
                ('QuotaPeakPagedPoolUsage', ctypes.c_size_t), ('QuotaPagedPoolUsage', ctypes.c_size_t),
                ('QuotaPeakNonPagedPoolUsage', ctypes.c_size_t), ('QuotaNonPagedPoolUsage', ctypes.c_size_t),
                ('PagefileUsage', ctypes.c_size_t), ('PeakPagefileUsage', ctypes.c_size_t),
            ]
        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        psapi = ctypes.WinDLL('psapi', use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = (
            wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD,
        )
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        process = kernel32.GetCurrentProcess()
        if psapi.GetProcessMemoryInfo(process, ctypes.byref(counters), counters.cb):
            return counters.PeakWorkingSetSize
        return None


def source_for(args):
    if args.input:
        return args.input.read_text(encoding='utf-8')
    if args.vendor == 'fortigate':
        from scripts.benchmarks.benchmark_fortigate_fast_excel import make_source
        count = args.scale
        source = make_source(1000 * count, 500 * count, 500 * count, 2000 * count)
        extra = {
            'basic': '',
            'synthetic': '',
            'wrapped': '        set comments "' + ('long readable comment ' * 50) + '"\n',
            'nat': '        set nat enable\n        set dstintf wan1\n',
            'validation': '        set srcaddr missing-address\n',
        }[args.workload]
        return source.replace('        set action accept\n', '        set action accept\n' + extra)
    if args.vendor == 'palo_alto':
        if args.workload == 'synthetic':
            return make_palo_alto_source(args.scale)
        fixture = FIXTURES[args.vendor]
        return (Path(__file__).resolve().parents[2] / 'tests/fixtures' / fixture).read_text(encoding='utf-8')
    if args.vendor == 'cisco_asa':
        return make_cisco_asa_source(args.scale)
    if args.vendor == 'cisco_ftd':
        return make_cisco_ftd_source(args.scale)
    if args.vendor == 'juniper_srx':
        return '\n'.join(['set system host-name benchmark-srx'] + [
            f'set security address-book global address host-{i} 192.0.2.1/32' for i in range(1000 * args.scale)])
    if args.vendor == 'checkpoint':
        return make_checkpoint_source(args.scale)
    raise ValueError(f'Unsupported benchmark vendor: {args.vendor}')


def make_cisco_asa_source(scale):
    count = 1000 * scale
    lines = ['hostname benchmark-asa']
    for index in range(count):
        lines.extend((
            f'object network bench-host-{index}',
            f' host 192.0.2.{index % 254 + 1}',
        ))
    return '\n'.join(lines)


def make_cisco_ftd_source(scale):
    count = 250 * scale
    lines = ['hostname benchmark-ftd']
    for index in range(count):
        lines.extend((
            f'interface GigabitEthernet{index}/0',
            f' nameif bench{index}',
            f' ip address 192.0.2.{index % 254 + 1} 255.255.255.0',
            '!',
            f'route bench{index} 10.{(index >> 16) & 255}.{(index >> 8) & 255}.{index & 255} 255.255.255.0 192.0.2.254',
        ))
    return '\n'.join(lines)


def make_checkpoint_source(scale):
    count = 1000 * scale
    return json.dumps({
        'format': 'checkpoint-export-v1',
        'responses': [{
            'command': 'show-objects',
            'collection_status': 'OK',
            'data': {
                'objects': [
                    {'name': f'bench-host-{index}', 'type': 'host', 'ipv4-address': f'192.0.2.{index % 254 + 1}'}
                    for index in range(count)
                ],
                'from': 1,
                'to': count,
                'total': count,
            },
        }],
    }, separators=(',', ':'))


def make_palo_alto_source(scale):
    address_count = 1000 * scale
    policy_count = 2000 * scale
    addresses = ''.join(
        f'<entry name="bench-address-{i}"><ip-netmask>10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}/32</ip-netmask></entry>'
        for i in range(address_count)
    )
    policies = ''.join(
        f'<entry name="bench-rule-{i}"><from><member>any</member></from><to><member>any</member></to>'
        f'<source><member>bench-address-{i % address_count}</member></source>'
        f'<destination><member>any</member></destination><service><member>any</member></service>'
        f'<application><member>any</member></application><action>allow</action></entry>'
        for i in range(policy_count)
    )
    return (
        '<config version="11.1.0"><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
        f'<address>{addresses}</address><rulebase><security><rules>{policies}</rules></security></rulebase>'
        '</entry></vsys></entry></devices></config>'
    )


def _shape(value, depth=0, seen=None):
    """Describe output structure without retaining configuration values."""
    if seen is None:
        seen = set()
    if depth >= 8:
        return type(value).__name__
    if value is None or isinstance(value, (str, bytes, int, float, bool)):
        return type(value).__name__
    identity = id(value)
    if identity in seen:
        return type(value).__name__
    seen.add(identity)
    try:
        if isinstance(value, dict):
            children = [_shape(child, depth + 1, seen) for child in value.values()]
            return {'type': 'dict', 'count': len(value), 'children': sorted(
                (json.dumps(child, sort_keys=True) for child in children)
            )}
        if isinstance(value, (list, tuple, set, frozenset)):
            values = list(value)
            child = _shape(values[0], depth + 1, seen) if values else None
            return {'type': type(value).__name__, 'count': len(values), 'item': child}
        fields = getattr(type(value), 'model_fields', None)
        if fields:
            children = [_shape(getattr(value, name), depth + 1, seen) for name in fields]
            return {'type': type(value).__name__, 'count': len(children), 'children': sorted(
                (json.dumps(child, sort_keys=True) for child in children)
            )}
        attributes = getattr(value, '__dict__', None)
        if isinstance(attributes, dict):
            children = [_shape(child, depth + 1, seen) for child in attributes.values()]
            return {'type': type(value).__name__, 'count': len(children), 'children': sorted(
                (json.dumps(child, sort_keys=True) for child in children)
            )}
        return type(value).__name__
    finally:
        seen.discard(identity)


def _shape_digest(value):
    encoded = json.dumps(_shape(value), sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def _content_digest(value):
    """Hash a normalized result without writing its source-derived values."""
    normalized = _canonical_data(value)
    if normalized is None:
        return None
    encoded = json.dumps(
        normalized, ensure_ascii=False, sort_keys=True, separators=(',', ':'), default=str,
    ).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def _canonical_data(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(key): _canonical_data(child) for key, child in sorted(value.items(), key=lambda item: str(item[0]))}
    if isinstance(value, (list, tuple)):
        return [_canonical_data(child) for child in value]
    if isinstance(value, (set, frozenset)):
        children = [_canonical_data(child) for child in value]
        return sorted(children, key=lambda child: json.dumps(child, sort_keys=True, default=str))
    if hasattr(value, 'model_dump'):
        return _canonical_data(value.model_dump(mode='python'))
    if is_dataclass(value):
        return _canonical_data(asdict(value))
    if hasattr(value, 'to_dict'):
        return _canonical_data(value.to_dict())
    attributes = getattr(value, '__dict__', None)
    if isinstance(attributes, dict):
        return _canonical_data(attributes)
    return str(value)


def _analysis_config(analysis):
    config = getattr(analysis, 'config', None)
    if config is None:
        config = getattr(getattr(analysis, 'extracted', None), 'config', None)
    return config


def _instrument_cache(client_app):
    stats = {'hits': 0, 'misses': 0}
    lock = threading.Lock()
    if client_app is None:
        return stats, lock
    cache = client_app.extensions.get('analysis_cache')
    if cache is None:
        return stats, lock
    original_get = cache.get

    def counted_get(vendor, source_digest):
        value = original_get(vendor, source_digest)
        with lock:
            stats['hits' if value is not None else 'misses'] += 1
        return value

    cache.get = counted_get
    return stats, lock


def _benchmark_conversion_plans(vendor, analysis, *, fingerprint_values=False):
    from fwmigrate.conversion.builtin import register_builtin_migration_planners, register_builtin_migration_workflows
    from fwmigrate.conversion.registry import migration_planners
    from fwmigrate.conversion.workflow_registry import migration_workflows

    register_builtin_migration_planners()
    register_builtin_migration_workflows()
    config = _analysis_config(analysis)
    derived = getattr(analysis, 'derived', None)
    plans = []
    started_all = perf_counter()
    if config is None or derived is None:
        return {'wall_seconds': 0.0, 'plans': plans}
    for workflow in migration_workflows.list():
        if workflow.source_vendor != vendor:
            continue
        started = perf_counter()
        try:
            source_copy, derived_copy = deepcopy((config, derived))
            copied = perf_counter()
            planner = migration_planners.get(workflow.source_vendor, workflow.target_vendor)
            planner_options = {}
            plan = planner.plan(source_copy, derived_copy, **planner_options)
            planned = perf_counter()
        except Exception as exc:
            plans.append({
                'pair_id': workflow.pair_id,
                'status': 'error',
                'error_type': type(exc).__name__,
                'duration_seconds': perf_counter() - started,
            })
        else:
            plans.append({
                'pair_id': workflow.pair_id,
                'status': 'planned',
                'plan_type': type(plan).__name__,
                'copy_seconds': copied - started,
                'planning_seconds': planned - copied,
                'shape_sha256': _shape_digest(plan),
                'normalized_plan_sha256': _content_digest(plan) if fingerprint_values else None,
                'duration_seconds': perf_counter() - started,
            })
    return {'wall_seconds': perf_counter() - started_all, 'plans': plans}


def worker(args):
    import openpyxl
    from openpyxl.xml import LXML
    from fwmigrate.collection.snapshot import sanitize_source
    from fwmigrate.source_reporting import ExcelExportMetrics, SourceReportMetrics, source_reporters
    from fwmigrate.source_reporting.builtin import register_builtin_source_reporters

    register_builtin_source_reporters()
    source = source_for(args)
    reporter = source_reporters.get(args.vendor)
    client_app = None
    if args.http:
        from fwmigrate.web import create_app
        client_app = create_app({'TESTING': True, 'API_RATE_LIMIT_PER_MINUTE': 100000,
                                'MAX_CONCURRENT_REQUESTS': max(2, args.concurrency)})
    cache_stats, cache_stats_lock = _instrument_cache(client_app)

    def clear_analysis_cache():
        if client_app is None:
            return
        for name in ('analysis_cache', 'sealed_source_store'):
            cache = client_app.extensions.get(name)
            if cache is not None:
                cache.clear()

    def run_once():
        if args.http and args.cache_state == 'cold':
            clear_analysis_cache()
        started = perf_counter()
        if client_app is not None:
            response = client_app.test_client().post('/api/extract/excel', json={
                'source_vendor': args.vendor, 'excel_profile': args.profile,
                'source': {'vendor': args.vendor, 'source_text': source}}, buffered=False)
            response_ready = perf_counter()
            try:
                size = 0
                for chunk in response.iter_encoded():
                    size += len(chunk)
                    if args.read_delay_ms:
                        sleep(args.read_delay_ms / 1000)
                consumed = perf_counter()
                return {
                    'total_seconds': consumed - started,
                    'response_generation_seconds': response_ready - started,
                    'transfer_seconds': consumed - response_ready,
                    'status': response.status_code,
                    'bytes': size,
                    'thread_count': threading.active_count(),
                    'connection_count': None,
                }
            finally:
                response.close()
        analysis_metrics, export_metrics = SourceReportMetrics(), ExcelExportMetrics()
        sanitize_started = perf_counter()
        safe = sanitize_source(args.vendor, source)
        sanitized = perf_counter()
        analysis_started = perf_counter()
        analysis = reporter.analyze_source(safe, metrics=analysis_metrics)
        analyzed = perf_counter()
        preview_started = perf_counter()
        preview = reporter.build_preview(analysis)
        previewed = perf_counter()
        preview_json = json.dumps(preview, ensure_ascii=False, separators=(',', ':'), default=str).encode('utf-8')
        serialized = perf_counter()
        export_started = perf_counter()
        with io.BytesIO() as output:
            options = {'profile': args.profile}
            if args.vendor == 'fortigate':
                options['metrics'] = export_metrics
            reporter.export_excel(analysis, output, **options)
            exported = perf_counter()
            size = output.tell()
            output.seek(0)
            # Read back ZIP/worksheet metadata outside the measured generation time.
            workbook = openpyxl.load_workbook(output, read_only=True)
            sheets = len(workbook.sheetnames)
            sheet_dimensions = [
                {'name': worksheet.title, 'rows': worksheet.max_row, 'columns': worksheet.max_column}
                for worksheet in workbook.worksheets
            ]
            workbook.close()
        conversion_started = perf_counter()
        synthetic_input = args.workload == 'synthetic' and args.input is None
        conversion = _benchmark_conversion_plans(
            args.vendor, analysis, fingerprint_values=synthetic_input,
        )
        conversion_finished = perf_counter()
        return {
            'total_seconds': exported - started,
            'sanitization_seconds': sanitized - sanitize_started,
            'analysis_seconds': analyzed - analysis_started,
            'preview_seconds': previewed - preview_started,
            'preview_serialization_seconds': serialized - previewed,
            'export_seconds': exported - export_started,
            'conversion_seconds': conversion_finished - conversion_started,
            'conversion_wall_seconds': conversion['wall_seconds'],
            'conversion_plans': conversion['plans'],
            'source_bytes': len(source.encode('utf-8')),
            'preview_bytes': len(preview_json),
            'preview_shape_sha256': _shape_digest(preview),
            'extraction_shape_sha256': _shape_digest(analysis),
            'normalized_preview_sha256': _content_digest(preview) if synthetic_input else None,
            'normalized_extraction_sha256': _content_digest(_analysis_config(analysis)) if synthetic_input else None,
            'export_shape_sha256': _shape_digest(sheet_dimensions),
            'bytes': size,
            'sheets': sheets,
            'status': 200,
            'thread_count': threading.active_count(),
            'connection_count': None,
            'analysis_metrics': analysis_metrics.as_dict(),
            'export_metrics': export_metrics.as_dict(),
        }

    if args.http and args.cache_state == 'warm':
        run_once()
    for _ in range(args.warmup):
        run_once()
    with cache_stats_lock:
        cache_stats['hits'] = 0
        cache_stats['misses'] = 0
    samples = []
    cpu_started = process_time()
    for _ in range(args.repeat):
        gc.collect()
        with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
            samples.extend(pool.map(lambda _: run_once(), range(args.concurrency)))
    cpu_seconds = process_time() - cpu_started
    peak = export_peak = None
    if args.measure_memory:
        gc.collect()
        tracemalloc.start()
        run_once()
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        if client_app is None:
            analysis = reporter.analyze_source(sanitize_source(args.vendor, source))
            gc.collect()
            tracemalloc.start()
            with io.BytesIO() as output:
                reporter.export_excel(analysis, output, profile=args.profile)
                _, export_peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            del analysis
    peak_rss = peak_rss_bytes()
    successes = [sample for sample in samples if sample['status'] == 200]
    from fwmigrate.native_runtime import native_status
    from fwmigrate.source_reporting.fast_xlsx import _fast_xlsx_native
    runtime_extensions = native_status()
    result = {'vendor': args.vendor, 'profile': args.profile, 'workload': args.workload, 'scale': args.scale,
              'created_at_utc': datetime.now(timezone.utc).isoformat(),
              'mode': 'http' if args.http else 'pipeline', 'concurrency': args.concurrency,
              'cache_state': args.cache_state if args.http else 'cold', 'cpu_seconds': cpu_seconds,
              'openpyxl': openpyxl.__version__, 'lxml': LXML, 'peak_rss_bytes': peak_rss,
              'peak_traced_pipeline_bytes': peak, 'peak_traced_export_bytes': export_peak,
              'request_count': len(samples),
              'thread_count_max': max((int(sample.get('thread_count', 0)) for sample in samples), default=0),
              'cache_hits': cache_stats['hits'], 'cache_misses': cache_stats['misses'],
              'http_transport': 'Flask test client; in-process, no TCP connections' if args.http else None,
              'connection_count': None,
              'excel_rows_native_active': bool(_fast_xlsx_native),
              'native_runtime': runtime_extensions,
              'environment': {
                  'python': sys.version.split()[0],
                  'os': platform.platform(),
                  'machine': platform.machine(),
                  'cpu_count': os.cpu_count(),
              },
              'statuses': {str(status): sum(sample['status'] == status for sample in samples)
                                                            for status in sorted({sample['status'] for sample in samples})}}
    for key in (
        'total_seconds', 'sanitization_seconds', 'analysis_seconds', 'preview_seconds',
        'preview_serialization_seconds', 'export_seconds', 'conversion_seconds',
        'conversion_wall_seconds', 'response_generation_seconds', 'transfer_seconds',
        'preview_bytes', 'bytes',
    ):
        values = sorted(sample[key] for sample in successes if key in sample)
        if values:
            result[key] = {'median': statistics.median(values), 'p95': values[math.ceil(len(values) * .95) - 1]}
    if successes:
        result['sample'] = successes[-1]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vendor', choices=['all', *FIXTURES], default='all')
    parser.add_argument('--profile', choices=['both', 'fast', 'full'], default='fast')
    parser.add_argument('--input', type=Path)
    parser.add_argument('--scale', type=int, default=1)
    parser.add_argument('--workload', choices=['basic', 'wrapped', 'nat', 'validation', 'synthetic'], default='basic')
    parser.add_argument('--repeat', type=int, default=5)
    parser.add_argument('--warmup', type=int, default=1)
    parser.add_argument('--http', action='store_true')
    parser.add_argument('--cache-state', choices=['cold', 'warm'])
    parser.add_argument('--concurrency', type=int, default=1)
    parser.add_argument('--read-delay-ms', type=float, default=0)
    parser.add_argument('--measure-memory', action='store_true')
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.cache_state is None:
        args.cache_state = 'warm' if args.http else 'cold'
    elif args.cache_state == 'warm' and not args.http:
        parser.error('--cache-state warm requires --http')
    if min(args.scale, args.repeat, args.concurrency) < 1 or args.warmup < 0 or not 0 <= args.read_delay_ms <= 1000:
        parser.error('counts must be positive; warmup nonnegative; read delay between 0 and 1000 ms')
    if args.input and args.vendor == 'all':
        parser.error('--input requires one vendor')
    if args.workload in {'wrapped', 'nat', 'validation'} and args.vendor != 'fortigate':
        parser.error('wrapped, nat, and validation workloads require --vendor fortigate')
    if args.workload == 'synthetic' and args.input:
        parser.error('--workload synthetic cannot be combined with --input')
    if args.worker:
        print(json.dumps(worker(args)))
        return
    for vendor in FIXTURES if args.vendor == 'all' else [args.vendor]:
        for profile in ['fast', 'full'] if args.profile == 'both' else [args.profile]:
            command = [sys.executable, str(Path(__file__).resolve()), '--worker', '--vendor', vendor,
                       '--profile', profile, '--scale', str(args.scale), '--workload', args.workload,
                       '--repeat', str(args.repeat), '--warmup', str(args.warmup), '--concurrency', str(args.concurrency),
                       '--read-delay-ms', str(args.read_delay_ms), '--cache-state', args.cache_state]
            if args.input:
                command.extend(['--input', str(args.input.resolve())])
            if args.http:
                command.append('--http')
            if args.measure_memory:
                command.append('--measure-memory')
            result = subprocess.run(command, capture_output=True, text=True, env=os.environ)
            if result.returncode:
                raise SystemExit(f'Benchmark failed for {vendor}/{profile}; inspect the case locally.')
            print(result.stdout.strip(), flush=True)


if __name__ == '__main__':
    main()
