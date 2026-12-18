import { loadPyodide } from './pyodide/pyodide.mjs';

let python;
const base = new URL('./', import.meta.url);
const local = name => new URL(name, base).href;
const asset = async name => {
  const response = await fetch(local(name));
  if (!response.ok) throw new Error('Runtime asset unavailable');
  return response;
};
const init = async () => {
  const started = performance.now();
  const elapsed = () => Math.round(performance.now() - started);
  const runtime = loadPyodide({indexURL: local('pyodide/')});
  const manifestRequest = asset('manifest.json').then(r => r.json());
  const archives = Promise.all([
    asset('application.zip').then(r => r.arrayBuffer()),
    asset('pure-packages.zip').then(r => r.arrayBuffer()),
    asset('wsgi_adapter.py').then(r => r.text()),
    asset('migration_transport.py').then(r => r.text()),
  ]).then(values => ({values, assetsReadyMs: elapsed()}));
  archives.catch(() => {});
  const [loaded, manifest] = await Promise.all([runtime, manifestRequest]);
  python = loaded;
  const wasmReadyMs = elapsed();
  const [archiveResult] = await Promise.all([archives, python.loadPackage(manifest.built)]);
  const packagesReadyMs = elapsed();
  const [appArchive, pureArchive, adapter, migrationTransport] = archiveResult.values;
  python.FS.mkdirTree('/app');
  python.FS.mkdirTree('/pure-packages');
  python.unpackArchive(appArchive, 'zip', {extractDir: '/app'});
  python.unpackArchive(pureArchive, 'zip', {extractDir: '/pure-packages'});
  python.FS.writeFile('/app/wsgi_adapter.py', adapter);
  python.FS.writeFile('/app/migration_transport.py', migrationTransport);
  const archivesExtractedMs = elapsed();
  python.globals.set('browser_origin', self.location.origin);
  // Do not enable pyodide-http or bridge Python sockets to browser networking.
  await python.runPythonAsync("import sys; sys.path[:0] = ['/app', '/pure-packages']; import wsgi_adapter; wsgi_adapter.initialize(browser_origin)");
  self.postMessage({type: 'ready', metrics: {elapsedMs: elapsed(), wasmReadyMs,
    assetsReadyMs: archiveResult.assetsReadyMs, packagesReadyMs, archivesExtractedMs,
    wasmAfterBytes: heapBytes()}});
};
// Linear memory capacity is diagnostic only; it is not the browser process RSS.
const heapBytes = () => python?._module?.HEAPU8?.buffer?.byteLength ?? null;
const ready = init();
ready.catch(() => self.postMessage({type: 'failed'}));
let queue = Promise.resolve();
self.onmessage = ({data}) => {
  queue = queue.then(async () => {
    await ready;
    const {id, body, ...request} = data;
    const started = performance.now();
    const before = heapBytes();
    python.globals.set('browser_request', JSON.stringify(request));
    python.globals.set('browser_body', new Uint8Array(body));
    let result;
    try {
      result = python.runPython("wsgi_adapter.dispatch(browser_request, bytes(browser_body.to_py()))");
      const [status, headers, payload] = result.toJs({create_pyproxies: false});
      // toJs already copies Python bytes to a JS typed array. Transfer its
      // standalone backing buffer directly; copy only a partial/non-owned view.
      const bytes = payload instanceof Uint8Array && payload.buffer instanceof ArrayBuffer &&
        payload.byteOffset === 0 && payload.byteLength === payload.buffer.byteLength &&
        payload.buffer !== python?._module?.HEAPU8?.buffer ? payload : Uint8Array.from(payload);
      const metrics = { elapsedMs: Math.round(performance.now() - started),
        wasmBeforeBytes: before, wasmAfterBytes: heapBytes(), responseBytes: bytes.byteLength };
      self.postMessage({id, status, headers: JSON.parse(headers), body: bytes.buffer, metrics}, [bytes.buffer]);
    } finally {
      result?.destroy();
      python.globals.delete('browser_request');
      python.globals.delete('browser_body');
    }
  }).catch(() => self.postMessage({id: data.id, error: true}));
};
