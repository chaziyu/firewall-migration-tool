let python;
let manifest;
let excelPackageLoaded = false;
const cancelledIds = new Set();

const base = new URL('./', import.meta.url);
const local = name => new URL(name, base).href;
const asset = async name => {
  const response = await fetch(local(name));
  if (!response.ok) throw new Error('Runtime asset unavailable');
  return response;
};

// Linear memory capacity is diagnostic only; it is not the browser process RSS.
const heapBytes = () => python?._module?.HEAPU8?.buffer?.byteLength ?? null;

const init = async () => {
  const started = performance.now();
  const elapsed = () => Math.round(performance.now() - started);
  manifest = await asset('manifest.json').then(r => r.json());
  const runtimeUrl = manifest.runtimeUrl || './pyodide/';
  const corePackagesUrl = manifest.packages?.core?.url || 'pure-packages.zip';
  const { loadPyodide } = await import(local(runtimeUrl + 'pyodide.mjs'));
  const runtime = loadPyodide({indexURL: local(runtimeUrl)});
  const archives = Promise.all([
    asset('application.zip').then(r => r.arrayBuffer()),
    asset(corePackagesUrl).then(r => r.arrayBuffer()),
    asset('wsgi_adapter.py').then(r => r.text()),
    asset('migration_transport.py').then(r => r.text()),
  ]).then(values => ({values, assetsReadyMs: elapsed()}));
  archives.catch(() => {});
  python = await runtime;
  const wasmReadyMs = elapsed();
  const [archiveResult] = await Promise.all([archives, python.loadPackage(manifest.built)]);
  const packagesReadyMs = elapsed();
  const [appArchive, coreArchive, adapter, migrationTransport] = archiveResult.values;
  python.FS.mkdirTree('/app');
  python.FS.mkdirTree('/pure-packages');
  python.unpackArchive(appArchive, 'zip', {extractDir: '/app'});
  python.unpackArchive(coreArchive, 'zip', {extractDir: '/pure-packages'});
  python.FS.writeFile('/app/wsgi_adapter.py', adapter);
  python.FS.writeFile('/app/migration_transport.py', migrationTransport);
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
  await python.runPythonAsync("import sys; sys.path[:0] = ['/app', '/pure-packages']; import wsgi_adapter; wsgi_adapter.initialize(browser_origin)");
  self.postMessage({type: 'ready', metrics: {elapsedMs: elapsed(), wasmReadyMs,
    assetsReadyMs: archiveResult.assetsReadyMs, packagesReadyMs, archivesExtractedMs,
    wasmAfterBytes: heapBytes(), excelPackageLoaded}});
};

const ready = init();
ready.catch(error => {
  // Startup errors contain no uploaded configuration; expose the stage in DevTools.
  console.error('Static Web runtime initialization failed:', error);
  self.postMessage({type: 'failed'});
});
let queue = Promise.resolve();
const mounts = new Map();
function releaseMounts(activePath) {
  for (const [path, directory] of mounts) {
    if (path === activePath) continue;
    python.FS.unmount(directory);
    python.FS.rmdir(directory);
    mounts.delete(path);
  }
}

self.onmessage = ({data}) => {
  if (data?.type === 'cancel') {
    cancelledIds.add(data.id);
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
    // Use a string sentinel across the JS/Python boundary: JS null is jsnull, not None.
    let mountPath = '';
    python.globals.set('browser_request', JSON.stringify(request));
    python.globals.set('browser_body', new Uint8Array(body));
    let result;
    try {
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
      python.globals.set('browser_mount', mountPath);
      python.globals.set('browser_progress', (stage, fraction) => {
        self.postMessage({type: 'archive-progress', id, stage: String(stage),
          fraction: typeof fraction === 'number' ? fraction : null});
      });
      result = python.runPython("wsgi_adapter.dispatch(browser_request, bytes(browser_body.to_py()), browser_mount, browser_progress)");
      const [status, headers, payload] = result.toJs({create_pyproxies: false});
      // toJs already copies Python bytes to a JS typed array. Transfer its
      // standalone backing buffer directly; copy only a partial/non-owned view.
      const bytes = payload instanceof Uint8Array && payload.buffer instanceof ArrayBuffer &&
        payload.byteOffset === 0 && payload.byteLength === payload.buffer.byteLength &&
        payload.buffer !== python?._module?.HEAPU8?.buffer ? payload : Uint8Array.from(payload);
      const metrics = { elapsedMs: Math.round(performance.now() - started),
        wasmBeforeBytes: before, wasmAfterBytes: heapBytes(), responseBytes: bytes.byteLength, excelPackageLoaded };
      self.postMessage({id, status, headers: JSON.parse(headers), body: bytes.buffer, metrics}, [bytes.buffer]);
    } finally {
      result?.destroy();
      python.globals.delete('browser_request');
      python.globals.delete('browser_body');
      python.globals.delete('browser_mount');
      python.globals.delete('browser_progress');
      releaseMounts(python.runPython('wsgi_adapter.active_archive_path()'));
    }
  }).catch(() => {
    cancelledIds.delete(data?.id);
    self.postMessage({id: data?.id, error: true});
  });
};
