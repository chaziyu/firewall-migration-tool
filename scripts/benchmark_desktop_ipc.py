"""Benchmark an isolated copy of the installed Windows desktop payload.

No debugging port or test hook is added to production code. The copy receives
a synthetic-input frontend probe and a distinct same-length instance mutex.
Results cover the actual WebView/native bridge/backend and one React upload.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
from pathlib import Path
import shutil
import statistics
import struct
import subprocess
import sys
import time
import uuid


PROBE = r"""
(() => {
  const settings = __SETTINGS__;
  const metrics = { timings_ms: {}, rpc_counts: {}, response_bytes: {} };
  const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
  async function waitFor(test, label) {
    const deadline = performance.now() + 60000;
    while (!test()) {
      if (performance.now() > deadline) throw new Error('Timed out: ' + label);
      await pause(20);
    }
  }
  let api, digest, features = [], canOpenObjects = false;
  async function write(stage, value = {}) {
    const bytes = new TextEncoder().encode(JSON.stringify({ stage, ...value }));
    let text = ''; for (const byte of bytes) text += String.fromCharCode(byte);
    const saved = await api.download_file(settings.run + '-' + stage + '.json', btoa(text));
    if (!saved.saved) throw new Error('Could not save benchmark marker: ' + saved.error);
  }
  async function runTask(method, params) {
    if (features.includes('desktop.task_run.v1')) {
      const r = await api.ipc_call('task.run', { task_id: crypto.randomUUID(), method, params });
      if (!r.ok) throw new Error(r.error?.message || method);
      return r.result;
    }
    const start = await api.ipc_call('task.start', { method, params });
    if (!start.ok) throw new Error(start.error?.message || method);
    while (true) {
      const r = await api.ipc_call('task.status', { task_id: start.result.task_id });
      if (!r.ok) throw new Error(r.error?.message || method);
      if (r.result.status === 'COMPLETED') return r.result.result;
      if (['FAILED', 'CANCELLED', 'TIMED_OUT'].includes(r.result.status)) throw new Error(JSON.stringify(r.result.error));
      await pause(100);
    }
  }
  async function measured(name, operation) {
    const t = performance.now(); const result = await operation();
    metrics.timings_ms[name] = performance.now() - t;
    return result;
  }
  (async () => {
    await waitFor(() => window.pywebview?.api?.ipc_call, 'bridge');
    api = window.pywebview.api;
    const original = api.ipc_call.bind(api);
    api.ipc_call = async (method, params) => {
      metrics.rpc_counts[method] = (metrics.rpc_counts[method] || 0) + 1;
      const response = await original(method, params);
      const result = response?.result?.status === 'COMPLETED' ? response.result.result : response?.result;
      if (result?.source_digest && result?.source_evidence) {
        digest = result.source_digest;
        canOpenObjects = Boolean(result.deferred_sections?.addresses
          || ['addresses','address_groups','services','service_groups'].some(key => result.sections?.[key]?.length));
      }
      return response;
    };
    await waitFor(() => document.getElementById('root')?.childElementCount, 'first React shell');
    metrics.timings_ms.shell_since_navigation = performance.now();
    await waitFor(() => document.querySelector('input[type=file]:not(:disabled)'), 'usable intake');
    metrics.timings_ms.intake_since_navigation = performance.now();
    const hello = api.backend_ready ? await api.backend_ready() : (await api.ipc_call('system.handshake', {})).result;
    features = hello.features;
    await write('idle', metrics);
    settings.source = await (await fetch('/benchmark-source.txt')).text();
    await pause(1000);
    await measured('react_upload_to_report', async () => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([settings.source], settings.sourceName, {type:'text/plain'}));
      const input = document.querySelector('input[type=file]');
      input.files = transfer.files; input.dispatchEvent(new Event('change', {bubbles:true}));
      await waitFor(() => document.querySelector('.source-report') && digest, 'React report');
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    });
    await write('report', metrics);
    await pause(1000);
    if (canOpenObjects) await measured('open_objects_section', async () => {
      const tab = [...document.querySelectorAll('[role=tab]')].find(item => item.textContent.trim().startsWith('Objects'));
      if (!tab) throw new Error('Objects navigation missing');
      tab.click();
      await waitFor(() => document.getElementById('report-panel-Objects')?.querySelector('tbody tr'), 'objects table');
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    });
    metrics.visible_table_rows = document.getElementById('report-panel-Objects')?.querySelectorAll('tbody tr').length ?? 0;
    await measured('open_policies_section', async () => {
      const tab = [...document.querySelectorAll('[role=tab]')].find(item => item.textContent.trim().startsWith('Policies & NAT'));
      if (!tab) throw new Error('Policy navigation missing');
      tab.click();
      await waitFor(() => document.getElementById('report-panel-' + encodeURIComponent('Policies & NAT'))?.querySelector('tbody tr'), 'policy table');
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    });
    metrics.visible_policy_rows = document.getElementById('report-panel-' + encodeURIComponent('Policies & NAT')).querySelectorAll('tbody tr').length;
    for (let i = 0; i < 5; i++) {
      await measured('where_used_' + i, () => runTask('source.where_used', {
        source_vendor:settings.vendor, source_digest:digest, query:'benchmark-nonexistent'
      }));
    }
    const artifact = await measured('full_excel', () => runTask('source.export_excel', {
      vendor:settings.vendor, source_digest:digest, profile:'full'
    }));
    const saved = await measured('artifact_save', () => original('artifact.save', {
      artifact_token:artifact.artifact_token, destination:settings.exportPath
    }));
    if (!saved.ok || !saved.result.saved) throw new Error('Artifact save failed');
    for (let i = 0; i < 5; i++) {
      await measured('cached_preview_' + i, async () => {
        const result = await runTask('source.preview', {
          vendor:settings.vendor, source_text:settings.source, defer_details:true
        });
        if (i === 0) metrics.response_bytes.preview = new TextEncoder().encode(JSON.stringify(result)).length;
      });
    }
    await write('repeated', metrics);
    await pause(1000);
    const reset = await original('system.reset', {});
    if (!reset.ok) throw new Error('Session reset failed');
    await write('reset', metrics);
    await pause(1500);
    await write('done', metrics);
    const panel = document.createElement('pre'); panel.textContent = 'DESKTOP BENCHMARK COMPLETE\n' + JSON.stringify(metrics, null, 2);
    document.body.append(panel);
  })().catch(async error => {
    if (api) await write('error', { error:String(error), ...metrics });
    document.body.append(document.createTextNode('BENCHMARK ERROR: ' + error));
  });
})();
"""


class ProcessEntry(ctypes.Structure):
    _fields_ = [
        ('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
        ('th32ProcessID', wintypes.DWORD), ('th32DefaultHeapID', ctypes.c_size_t),
        ('th32ModuleID', wintypes.DWORD), ('cntThreads', wintypes.DWORD),
        ('th32ParentProcessID', wintypes.DWORD), ('pcPriClassBase', wintypes.LONG),
        ('dwFlags', wintypes.DWORD), ('szExeFile', wintypes.WCHAR * 260),
    ]


class MemoryCounters(ctypes.Structure):
    _fields_ = [('cb', wintypes.DWORD), ('PageFaultCount', wintypes.DWORD)] + [
        (name, ctypes.c_size_t) for name in (
            'PeakWorkingSetSize', 'WorkingSetSize', 'QuotaPeakPagedPoolUsage',
            'QuotaPagedPoolUsage', 'QuotaPeakNonPagedPoolUsage', 'QuotaNonPagedPoolUsage',
            'PagefileUsage', 'PeakPagefileUsage', 'PrivateUsage',
        )
    ]


class WindowsMetrics:
    def __init__(self):
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.psapi = ctypes.WinDLL('psapi', use_last_error=True)
        self.kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        self.kernel.OpenProcess.restype = wintypes.HANDLE
        self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessEntry)]
        self.kernel.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessEntry)]
        self.psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(MemoryCounters), wintypes.DWORD]
        self.kernel.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        self.kernel.CreateEventW.restype = wintypes.HANDLE
        self.kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]

    @staticmethod
    def downloads_path():
        class Guid(ctypes.Structure):
            _fields_ = [('data1', wintypes.DWORD), ('data2', wintypes.WORD),
                        ('data3', wintypes.WORD), ('data4', ctypes.c_ubyte * 8)]
        shell = ctypes.WinDLL('shell32', use_last_error=True)
        shell.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(Guid), wintypes.DWORD,
                                             wintypes.HANDLE, ctypes.POINTER(wintypes.LPWSTR)]
        guid = Guid.from_buffer_copy(uuid.UUID('374de290-123f-4565-9164-39c4925e467b').bytes_le)
        path = wintypes.LPWSTR()
        if shell.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(path)) != 0:
            raise OSError('Could not resolve the Windows Downloads folder')
        try:
            return Path(path.value)
        finally:
            ole = ctypes.WinDLL('ole32')
            ole.CoTaskMemFree.argtypes = [ctypes.c_void_p]
            ole.CoTaskMemFree(ctypes.cast(path, ctypes.c_void_p))

    @staticmethod
    def listening_pids(pids):
        iphelper = ctypes.WinDLL('iphlpapi', use_last_error=True)
        listeners = []
        for family, row_size, owner_offset in ((2, 24, 20), (23, 56, 52)):
            size = wintypes.DWORD()
            iphelper.GetExtendedTcpTable(None, ctypes.byref(size), False, family, 3, 0)
            buffer = ctypes.create_string_buffer(size.value)
            if iphelper.GetExtendedTcpTable(buffer, ctypes.byref(size), False, family, 3, 0):
                raise OSError('Could not inspect desktop TCP listeners')
            count = struct.unpack_from('I', buffer, 0)[0]
            for index in range(count):
                pid = struct.unpack_from('I', buffer, 4 + row_size * index + owner_offset)[0]
                if pid in pids:
                    listeners.append({'pid': pid, 'family': family})
        return listeners

    def sample(self, root_pid):
        snapshot = self.kernel.CreateToolhelp32Snapshot(2, 0)
        if snapshot == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        entries = []
        entry = ProcessEntry(dwSize=ctypes.sizeof(ProcessEntry))
        try:
            ok = self.kernel.Process32FirstW(snapshot, ctypes.byref(entry))
            if not ok:
                raise ctypes.WinError(ctypes.get_last_error())
            while ok:
                entries.append((entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile))
                ok = self.kernel.Process32NextW(snapshot, ctypes.byref(entry))
        finally:
            self.kernel.CloseHandle(snapshot)
        pids = {root_pid}
        for _ in range(8):
            updated = pids | {pid for pid, parent, _ in entries if parent in pids}
            if updated == pids:
                break
            pids = updated
        working_set = private = 0
        names = []
        for pid, _, name in entries:
            if pid not in pids:
                continue
            handle = self.kernel.OpenProcess(0x1000 | 0x10, False, pid)
            if not handle:
                continue
            counters = MemoryCounters(cb=ctypes.sizeof(MemoryCounters))
            try:
                if self.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                    working_set += counters.WorkingSetSize
                    private += counters.PrivateUsage
                    names.append(name)
            finally:
                self.kernel.CloseHandle(handle)
        if root_pid not in {pid for pid, _, _ in entries}:
            raise RuntimeError('Desktop process exited during memory sampling')
        if not names:
            raise RuntimeError('Could not sample any desktop processes')
        return {'working_set_mib': working_set / 1048576, 'private_mib': private / 1048576,
                'process_count': len(names), 'pids': sorted(pids), 'names': names}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--label', required=True)
    parser.add_argument('--repeat', type=int, default=3)
    parser.add_argument('--vendor', choices=['fortigate', 'palo_alto'], default='fortigate')
    args = parser.parse_args()
    if sys.platform != 'win32':
        parser.error('Windows is required')
    if args.repeat < 1:
        parser.error('repeat must be positive')
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    app = args.output / f'{args.label}-app'
    if app.exists():
        parser.error(f'Use a new label/output; isolated payload already exists: {app}')
    shutil.copytree(args.payload, app)
    launcher = app / 'FirewallMigrationTool.exe'
    original = launcher.read_bytes()
    original_hash = hashlib.sha256(original).hexdigest()
    old_mutex = 'Local\\FirewallMigrationTool_SingleInstance'.encode('utf-16le')
    new_mutex = ('Local\\FMTBench_' + uuid.uuid4().hex[:27]).encode('utf-16le')
    assert len(old_mutex) == len(new_mutex)
    assert original.count(old_mutex) == 1, 'Expected one desktop instance mutex'
    launcher.write_bytes(original.replace(old_mutex, new_mutex))
    if args.vendor == 'fortigate':
        from benchmark_fortigate_fast_excel import make_source
        source = make_source(1000, 500, 500, 2000)
        source_name = 'synthetic-fortigate.conf'
    else:
        from benchmark_excel_exports import make_palo_alto_source
        source = make_palo_alto_source(1)
        source_name = 'synthetic-pan-os.xml'
    dist = app / 'frontend_dist'
    index = (dist / 'index.html').read_text(encoding='utf-8')
    windows = WindowsMetrics()
    downloads = windows.downloads_path()
    (dist / 'benchmark-source.txt').write_text(source, encoding='utf-8', newline='')
    rows = []
    for run in range(args.repeat):
        run_id = f'fmt-perf-{args.label}-{uuid.uuid4().hex[:12]}'
        settings = {'run': run_id, 'sourceName': source_name, 'vendor': args.vendor,
                    'exportPath': str(args.output / f'{run_id}.xlsx')}
        (dist / 'benchmark-probe.js').write_text(PROBE.replace('__SETTINGS__', json.dumps(settings)), encoding='utf-8')
        (dist / 'index.html').write_text(index.replace('<head>', '<head><script src="/benchmark-probe.js"></script>', 1), encoding='utf-8')
        event_name = 'Local\\' + run_id
        event = windows.kernel.CreateEventW(None, True, False, event_name)
        if not event:
            raise ctypes.WinError(ctypes.get_last_error())
        started = time.perf_counter()
        process = None
        render_ms = None
        samples = []
        result = None
        stage = 'starting'
        observed = set()
        try:
            process = subprocess.Popen([str(launcher), '--render-ready-event', event_name], cwd=app)
            while time.perf_counter() - started < 120:
                if render_ms is None and windows.kernel.WaitForSingleObject(event, 0) == 0:
                    render_ms = (time.perf_counter() - started) * 1000
                for next_stage in ('idle', 'report', 'repeated', 'reset', 'done', 'error'):
                    path = downloads / f'{run_id}-{next_stage}.json'
                    if path.is_file() and next_stage not in observed:
                        try:
                            value = json.loads(path.read_text(encoding='utf-8'))
                        except (ValueError, OSError):
                            continue
                        observed.add(next_stage)
                        stage = next_stage
                        if stage in {'done', 'error'}:
                            result = value
                sample = windows.sample(process.pid)
                sample.update(elapsed_ms=(time.perf_counter() - started) * 1000, stage=stage)
                samples.append(sample)
                if result is not None or process.poll() is not None:
                    break
                time.sleep(0.05)
            if result is None:
                raise RuntimeError(f'Benchmark did not finish: {stage}, exit={process.poll()}')
            if 'error' in result:
                raise RuntimeError(result['error'])
            row = {'label': args.label, 'vendor': args.vendor, 'run': run + 1, 'render_ready_ms': render_ms,
                   'original_launcher_sha256': original_hash, 'source_bytes': len(source.encode()),
                   **result, 'tcp_listeners_at_completion': windows.listening_pids(samples[-1]['pids']),
                   'memory_samples': samples}
            rows.append(row)
            (args.output / f'{args.label}-results.json').write_text(json.dumps(rows, indent=2), encoding='utf-8')
            print(json.dumps({key: value for key, value in row.items() if key != 'memory_samples'}), flush=True)
        finally:
            # The launcher's existing job object closes only this isolated tree.
            if process is not None:
                process.terminate()
                process.wait(timeout=10)
            windows.kernel.CloseHandle(event)
    summary = {'label': args.label, 'runs': len(rows),
               'render_ready_ms': statistics.median(row['render_ready_ms'] for row in rows),
               'timings_ms': {key: statistics.median(row['timings_ms'][key] for row in rows)
                              for key in rows[0]['timings_ms']},
               'peak_tree_working_set_mib': statistics.median(max(s['working_set_mib'] for s in row['memory_samples']) for row in rows),
               'peak_tree_private_mib': statistics.median(max(s['private_mib'] for s in row['memory_samples']) for row in rows)}
    for stage in ('idle', 'report', 'repeated', 'reset'):
        for metric in ('working_set_mib', 'private_mib'):
            values = [statistics.median(s[metric] for s in row['memory_samples'] if s['stage'] == stage) for row in rows]
            summary[f'{stage}_{metric}'] = statistics.median(values)
    (args.output / f'{args.label}-summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
