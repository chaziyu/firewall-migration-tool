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
  python = await loadPyodide({indexURL: local('pyodide/')});
  const manifest = await (await asset('manifest.json')).json();
  await python.loadPackage(manifest.built);
  const micropip = python.pyimport('micropip');
  try {
    // All pure and native wheels are bundled by CI, no runtime PyPI lookup.
    const urls = manifest.wheels.map(name => local('wheels/' + name));
    await micropip.install.callKwargs(urls, {deps: false});
  } finally { micropip.destroy(); }
  python.FS.mkdirTree('/app');
  python.unpackArchive(await (await asset('application.zip')).arrayBuffer(), 'zip', {extractDir: '/app'});
  python.FS.writeFile('/app/wsgi_adapter.py', await (await asset('wsgi_adapter.py')).text());
  python.globals.set('browser_origin', self.location.origin);
  // Do not enable pyodide-http or bridge Python sockets to browser networking.
  await python.runPythonAsync("import sys; sys.path.insert(0, '/app'); import wsgi_adapter; wsgi_adapter.initialize(browser_origin)");
  self.postMessage({type: 'ready'});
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
