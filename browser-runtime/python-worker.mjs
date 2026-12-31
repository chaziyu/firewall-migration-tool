let python;
let manifest;
let excelPackageLoaded = false;
let asgiAdapterInitialized = false;
const cancelledIds = new Set();
const loadedDocumentPackages = new Set();
const completedWasmPackages = new Set();
const loadedWasmPackages = new Set();

const base = new URL('./', import.meta.url);
const local = name => new URL(name, base).href;
const asset = async name => {
  const response = await fetch(local(name));
  if (!response.ok) throw new Error('Runtime asset unavailable');
  return response;
};

// Linear memory capacity is diagnostic only; it is not the browser process RSS.
const heapBytes = () => python?._module?.HEAPU8?.buffer?.byteLength ?? null;

async function loadDocumentPackage(name) {
  if (loadedDocumentPackages.has(name)) return;
  const group = manifest.packages?.[name];
  if (!group) throw new Error('Optional document package unavailable');
  const url = new URL(group.url, base);
  if (url.origin !== self.location.origin || url.search || url.hash ||
      !url.pathname.endsWith('/' + name + '-' + group.sha256.slice(0, 16) + '.zip')) {
    throw new Error('Invalid optional document package URL');
  }
  const [bytes] = await Promise.all([
    asset(group.url).then(r => r.arrayBuffer()),
    python.loadPackage(group.built),
  ]);
  // The local runtime also supports HTTP-only intranet static hosting.
  // Use Python's hash implementation rather than requiring a secure context.
  python.globals.set('optional_package_bytes', new Uint8Array(bytes));
  let digest;
  try {
    digest = python.runPython("__import__('hashlib').sha256(bytes(optional_package_bytes.to_py())).hexdigest()");
  } finally {
    python.globals.delete('optional_package_bytes');
  }
  if (bytes.byteLength !== group.bytes || digest !== group.sha256) throw new Error('Document package integrity check failed');
  const directory = '/optional-' + name;
  python.FS.mkdirTree(directory);
  python.unpackArchive(bytes, 'zip', {extractDir: directory});
  python.runPython('import sys, importlib; sys.path.insert(0, ' + JSON.stringify(directory) + '); importlib.invalidate_caches()');
  loadedDocumentPackages.add(name);
}

const init = async () => {
  const started = performance.now();
  const elapsed = () => Math.round(performance.now() - started);
  manifest = await asset('manifest.json').then(r => r.json());
  const manifestReadyMs = elapsed();
  const runtimeUrl = manifest.runtimeUrl || './pyodide/';
  const corePackagesUrl = manifest.packages?.core?.url || 'pure-packages.zip';
  // Start all independent downloads immediately, including while the runtime module loads.
  const archives = Promise.all([
    asset('application.zip').then(r => r.arrayBuffer()),
    asset(corePackagesUrl).then(r => r.arrayBuffer()),
    asset('wsgi_adapter.py').then(r => r.text()),
    asset('asgi_adapter.py').then(r => r.text()),
  ]).then(values => ({values, assetsReadyMs: elapsed()}));
  archives.catch(() => {});
  const { loadPyodide } = await import(local(runtimeUrl + 'pyodide.mjs'));
  const runtimeModuleReadyMs = elapsed();
  python = await loadPyodide({indexURL: local(runtimeUrl)});
  const wasmReadyMs = elapsed();
  const [archiveResult, builtPackagesReadyMs] = await Promise.all([
    archives, python.loadPackage(manifest.built).then(() => elapsed()),
  ]);
  python.globals.set('browser_wasm_enabled', Boolean(manifest.wasmExtensions?.length));
  python.globals.set('browser_wasm_modules', JSON.stringify(manifest.wasmExtensions || []));
  python.globals.set('browser_export_formats', JSON.stringify(['text', 'excel', 'word', 'pdf']));
  const packagesReadyMs = elapsed();
  const [appArchive, coreArchive, adapter, asgiAdapter] = archiveResult.values;
  python.FS.mkdirTree('/app');
  python.FS.mkdirTree('/pure-packages');
  python.unpackArchive(appArchive, 'zip', {extractDir: '/app'});
  python.unpackArchive(coreArchive, 'zip', {extractDir: '/pure-packages'});
  python.FS.writeFile('/app/wsgi_adapter.py', adapter);
  python.FS.writeFile('/app/asgi_adapter.py', asgiAdapter);
  const archivesExtractedMs = elapsed();
  python.globals.set('browser_origin', self.location.origin);
  // Import-triggered loading keeps route and vendor logic independent of packaging.
  // Only this immutable, same-origin build asset can be fetched synchronously.
  const excelPackage = manifest.packages?.excel;
  if (excelPackage) {
    const url = new URL(excelPackage.url, base);
    if (url.origin !== self.location.origin || !url.pathname.endsWith('/excel-' + excelPackage.sha256.slice(0, 16) + '.zip') || url.search || url.hash) {
      throw new Error('Invalid optional package URL');
    }
    python.globals.set('load_excel_package', () => {
      const request = new XMLHttpRequest();
      request.open('GET', url.href, false);
      request.responseType = 'arraybuffer';
      request.send();
      if (request.status !== 200 || request.response?.byteLength !== excelPackage.bytes) {
        throw new Error('Excel package unavailable');
      }
      excelPackageLoaded = true;
      return new Uint8Array(request.response);
    });
    python.runPython(`
import sys, io, zipfile, importlib.machinery
class _LazyExcelPackages:
    def find_spec(self, fullname, path=None, target=None):
        if fullname not in ("openpyxl", "et_xmlfile"):
            return None
        import hashlib
        payload = bytes(load_excel_package().to_py())
        if hashlib.sha256(payload).hexdigest() != excel_package_sha:
            raise ImportError("Excel package integrity check failed")
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            archive.extractall("/excel-packages")
        sys.path.insert(0, "/excel-packages")
        sys.meta_path.remove(self)
        return importlib.machinery.PathFinder.find_spec(fullname, path, target)
sys.meta_path.insert(0, _LazyExcelPackages())
`.replace('excel_package_sha', JSON.stringify(excelPackage.sha256)));
  }
  // Do not enable pyodide-http or bridge Python sockets to browser networking.
  const pythonStartedMs = elapsed();
  const backendTimings = JSON.parse(await python.runPythonAsync("import sys; sys.path[:0] = ['/app', '/pure-packages']; import wsgi_adapter; wsgi_adapter.initialize(browser_origin, wasm_enabled=browser_wasm_enabled, wasm_modules=browser_wasm_modules, export_formats=browser_export_formats)"));
  self.postMessage({type: 'ready', metrics: {elapsedMs: elapsed(), manifestReadyMs, runtimeModuleReadyMs, wasmReadyMs,
    assetsReadyMs: archiveResult.assetsReadyMs, builtPackagesReadyMs, packagesReadyMs, archivesExtractedMs,
    archiveExtractionMs: archivesExtractedMs - packagesReadyMs, pythonInitializationMs: elapsed() - pythonStartedMs,
    ...backendTimings,
    wasmAfterBytes: heapBytes(), excelPackageLoaded, wasmExtensionsLoaded: false}});
};

const ready = init();
ready.catch(error => {
  // Startup errors contain no uploaded configuration; expose the stage in DevTools.
  console.error('Static Web runtime initialization failed:', error);
  self.postMessage({type: 'failed'});
});
function parseRequestTarget(request, body) {
  const route = String(request.path || '').split('?')[0].replace(/\/$/, '');
  const isTsf = route.startsWith('/api/tsf/');
  let format = '';
  if (request.method === 'POST' && route.endsWith('/export')) {
    try { format = String(JSON.parse(new TextDecoder().decode(body)).format || 'excel').toLowerCase(); } catch {}
  }
  return {route, isTsf, format};
}

// Install compiled packages asynchronously before synchronous Flask dispatch.
async function prepareWasm(request, target) {
  const groups = manifest.wasmPackages || [];
  if (!groups.length) return;
  const {route, isTsf, format} = target;
  const isExcel = /\/excel(?:\/|$)/.test(route) || (isTsf && format === 'excel');
  const compute = (request.method === 'POST' && !/^\/api\/(chat|update|collection|session\/(?:reset|touch|close))(?:\/|$)/.test(route)) || isTsf;
  for (const pkg of groups) {
    if (completedWasmPackages.has(pkg.name)) continue;
    if (!(pkg.group === 'all' ? compute || isExcel : pkg.group === 'core' ? compute :
          pkg.group === 'tsf' ? isTsf : isExcel)) continue;
    let loaded = false;
    let loadError = null;
    try {
      await python.loadPackage(pkg.name);
      loaded = true;
      loadedWasmPackages.add(pkg.name);
    } catch (error) {
      loadError = error;
    }
    python.globals.set('wasm_package_modules', JSON.stringify(pkg.modules));
    python.globals.set('wasm_package_loaded', loaded);
    try {
      python.runPython('wsgi_adapter.complete_wasm_package(wasm_package_modules, wasm_package_loaded)');
      completedWasmPackages.add(pkg.name);
    } finally {
      python.globals.delete('wasm_package_modules');
      python.globals.delete('wasm_package_loaded');
    }
    if (loadError) {
      throw new Error(`Required WASM package unavailable: ${pkg.group}`, {cause: loadError});
    }
  }
}

// Lifecycle uses a fixed same-origin asset directory, never a device-specific URL.
const lifecycleBase = new URL('../../lifecycle/', base);
const lifecycleNames = new Set(['fortigate_lifecycle.json', 'fortios_supported_models.json',
  'paloalto_lifecycle.json', 'cisco_asa_lifecycle.json']);
async function lifecycleText(name, maxBytes, signal) {
  if (name !== 'manifest.json' && !lifecycleNames.has(name)) throw new Error('Invalid catalog name');
  const url = new URL(name, lifecycleBase);
  if (url.origin !== self.location.origin) throw new Error('Invalid catalog origin');
  const response = await fetch(url, {cache: name === 'manifest.json' ? 'no-store' : 'no-cache',
    credentials: 'omit', redirect: 'error', signal});
  if (!response.ok || !response.body) throw new Error('Catalog unavailable');
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
  let size = 0;
  let text = '';
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) throw new Error('Oversized catalog');
      text += decoder.decode(value, {stream: true});
    }
    return text + decoder.decode();
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

async function refreshLifecycle() {
  const due = python.runPython('from fwmigrate.analysis.maintenance import catalog_snapshot; catalog_snapshot.due()');
  if (!due) return;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  const signal = controller.signal;
  python.globals.set('lifecycle_manifest_text', '');
  python.globals.set('lifecycle_catalog_texts', '{}');
  try {
    const manifestText = await lifecycleText('manifest.json', 16 * 1024, signal);
    python.globals.set('lifecycle_manifest_text', manifestText);
    const names = JSON.parse(python.runPython('catalog_snapshot.browser_plan(lifecycle_manifest_text)'));
    const texts = Object.fromEntries(await Promise.all(names.map(async name =>
      [name, await lifecycleText(name, 2 * 1024 * 1024, signal)])));
    python.globals.set('lifecycle_catalog_texts', JSON.stringify(texts));
    python.runPython('catalog_snapshot.browser_accept(lifecycle_manifest_text, lifecycle_catalog_texts)');
  } catch {
    python.runPython('catalog_snapshot.failed()');
  } finally {
    clearTimeout(timeout);
    python.globals.delete('lifecycle_manifest_text');
    python.globals.delete('lifecycle_catalog_texts');
  }
}

let queue = Promise.resolve();
const mounts = new Map();
function releaseMounts(activePaths) {
  for (const [path, directory] of mounts) {
    if (activePaths.includes(path)) continue;
    python.FS.unmount(directory);
    python.FS.rmdir(directory);
    mounts.delete(path);
  }
}

self.onmessage = ({data}) => {
  if (data?.type === 'ping') {
    // Respond only once the runtime is initialized and the event loop is live.
    void ready.then(() => self.postMessage({type: 'pong', id: data.id})).catch(() => {});
    return;
  }
  if (data?.type === 'cancel') {
    if (typeof data.id === 'number' || typeof data.id === 'string') cancelledIds.add(data.id);
    return;
  }
  queue = queue.then(async () => {
    if (cancelledIds.delete(data.id)) {
      return;
    }
    await ready;
    if (cancelledIds.delete(data.id)) {
      return;
    }
    const {id, body, mountedFile, ...request} = data;
    const started = performance.now();
    const before = heapBytes();
    if (cancelledIds.delete(id)) {
      return;
    }
    // Use fixed diagnostic stages; never expose configuration, filenames,
    // Python tracebacks or exception messages through worker responses.
    let stage = 'wasm';
    let mountPath = '';
    let result;
    let response;
    const globals = [];
    const setGlobal = (name, value) => { python.globals.set(name, value); globals.push(name); };
    try {
      const target = parseRequestTarget(request, body);
      if (request.method === 'GET' && target.route === '/api/lifecycle') {
        await refreshLifecycle();
      }
      await prepareWasm(request, target);
      stage = 'documents';
      if (request.method === 'POST' && /^\/api\/tsf\/(health|logs|tac)\/export$/.test(target.route)) {
        if (target.format === 'word' || target.format === 'pdf') await loadDocumentPackage(target.format);
      }
      stage = 'mount';
      if (mountedFile) {
        const directory = '/input-' + id;
        const fs = python.FS.filesystems?.WORKERFS;
        if (!fs) throw new Error('WORKERFS is unavailable');
        python.FS.mkdir(directory);
        try {
          python.FS.mount(fs, {blobs: [{name: 'source', data: mountedFile}]}, directory);
        } catch (error) { python.FS.rmdir(directory); throw error; }
        mountPath = directory + '/source';
        mounts.set(mountPath, directory);
        self.postMessage({type: 'archive-progress', id, stage: 'indexing', fraction: null});
      }
      stage = 'dispatch';
      const asgiRoutes = new Set([
        'GET /api/capabilities',
        'GET /api/vendors',
        'GET /api/reference/cves',
        'GET /api/lifecycle',
        'POST /api/preview',
        'POST /api/preview/section',
        'POST /api/source-objects/analysis',
        'POST /api/source/where-used',
        'POST /api/fg/where-used',
        'POST /api/pa/where-used',
        'POST /api/source/sanitize',
        'POST /api/fortigate/portable-cli',
        'POST /api/source/overview',
        'POST /api/source/audit',
        'POST /api/source/exposure-probe',
        'POST /api/source/pm-lookup',
        'POST /api/source/pm-lookup/export',
        'POST /api/source/ssl-to-ipsec',
        'POST /api/source/policy-lookup',
        'POST /api/source/route-lookup',
        'POST /api/source/packet-trace',
        'POST /api/source/config-diff',
        'GET /api/conversion/pairs',
        'POST /api/conversion',
        'POST /api/checkpoint-backup/upload',
        'POST /api/fmc-backup/upload',
        'POST /api/fmc-backup/select',
        'POST /api/fmc-backup/section',
        'POST /api/fmc-backup/overview',
        'POST /api/fmc-backup/audit',
        'POST /api/fmc-backup/excel',
        'POST /api/extract/excel',
        'POST /api/tsf/upload',
        'GET /api/tsf/download',
        'POST /api/session/reset',
      ]);
      const isAsgiDynamic = (target.route.startsWith('/api/conversion/') &&
        /^\/api\/conversion\/[^/]+(?:\/(?:result|cli|export))?$/.test(target.route)) ||
        (request.method === 'DELETE' && /^\/api\/fmc-backup\/[^/]+$/.test(target.route));
      const isAsgi = asgiRoutes.has(request.method + ' ' + target.route) || isAsgiDynamic;
      let asgiInitMs = null;
      setGlobal('browser_request', JSON.stringify(request));
      setGlobal('browser_body', new Uint8Array(body));
      setGlobal('browser_mount', mountPath);
      setGlobal('browser_progress', (stage, fraction) => {
        self.postMessage({type: 'archive-progress', id, stage: String(stage),
          fraction: typeof fraction === 'number' ? fraction : null});
      });
      if (isAsgi) {
        if (!asgiAdapterInitialized) {
          const initMeta = JSON.parse(python.runPython("import asgi_adapter; asgi_adapter.initialize()"));
          asgiInitMs = initMeta.asgiInitMs;
          asgiAdapterInitialized = true;
        }
        result = await python.runPythonAsync("await asgi_adapter.dispatch(browser_request, bytes(browser_body.to_py()), browser_mount, browser_progress)");
      } else {
        result = python.runPython("wsgi_adapter.dispatch(browser_request, bytes(browser_body.to_py()), browser_mount, browser_progress)");
      }
      stage = 'response';
      const [status, headers, payload] = result.toJs({create_pyproxies: false});
      // toJs already copies Python bytes to a JS typed array. Transfer its
      // standalone backing buffer directly; copy only a partial/non-owned view.
      const bytes = payload instanceof Uint8Array && payload.buffer instanceof ArrayBuffer &&
        payload.byteOffset === 0 && payload.byteLength === payload.buffer.byteLength &&
        payload.buffer !== python?._module?.HEAPU8?.buffer ? payload : Uint8Array.from(payload);
      const metrics = { elapsedMs: Math.round(performance.now() - started),
        wasmBeforeBytes: before, wasmAfterBytes: heapBytes(), responseBytes: bytes.byteLength,
        excelPackageLoaded, wasmGroupsLoaded: [...loadedWasmPackages],
        dispatchEngine: isAsgi ? 'asgi' : 'wsgi',
        ...(asgiInitMs !== null ? { asgiInitMs } : {}) };
      response = {id, status, headers: JSON.parse(headers), body: bytes.buffer, metrics};
    } catch (error) {
      const code = error instanceof WebAssembly.RuntimeError ? 'runtime' : stage;
      console.error('Local worker operation failed:', code);
      response = {id, error: code};
    } finally {
      // Preserve the original failure and send exactly one response, only
      // after cleanup. A failed cleanup must not mask an earlier error.
      try {
        result?.destroy();
        for (const name of globals) python.globals.delete(name);
        releaseMounts(JSON.parse(python.runPython('wsgi_adapter.finish_archive_request()')));
      } catch {
        console.error('Local worker operation failed: cleanup');
        if (!response?.error) response = {id, error: 'cleanup'};
      }
    }
    if (cancelledIds.delete(id)) return;
    self.postMessage(response, response.body ? [response.body] : []);
  }).catch(() => {
    console.error('Local worker operation failed: runtime');
    cancelledIds.delete(data?.id);
    self.postMessage({id: data?.id, error: 'runtime'});
  });
};
