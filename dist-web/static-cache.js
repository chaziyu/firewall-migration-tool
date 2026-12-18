const RUNTIME_VERSION = "64159465862d9af3a27b";
const STATIC_ASSETS = ["browser-runtime-64159465862d9af3a27b/application.zip", "browser-runtime-64159465862d9af3a27b/bootstrap.js", "browser-runtime-64159465862d9af3a27b/manifest.json", "browser-runtime-64159465862d9af3a27b/migration_transport.py", "browser-runtime-64159465862d9af3a27b/pure-packages.zip", "browser-runtime-64159465862d9af3a27b/pyodide/annotated_types-0.7.0-py3-none-any.whl", "browser-runtime-64159465862d9af3a27b/pyodide/cffi-2.0.0-cp314-cp314-pyemscripten_2026_0_wasm32.whl", "browser-runtime-64159465862d9af3a27b/pyodide/charset_normalizer-3.4.7-py3-none-any.whl", "browser-runtime-64159465862d9af3a27b/pyodide/click-8.3.1-py3-none-any.whl", "browser-runtime-64159465862d9af3a27b/pyodide/cryptography-47.0.0-cp314-abi3-pyemscripten_2026_0_wasm32.whl", "browser-runtime-64159465862d9af3a27b/pyodide/jinja2-3.1.6-py3-none-any.whl", "browser-runtime-64159465862d9af3a27b/pyodide/lxml-6.1.3-cp314-cp314-pyemscripten_2026_0_wasm32.whl", "browser-runtime-64159465862d9af3a27b/pyodide/markupsafe-3.0.3-cp314-cp314-pyemscripten_2026_0_wasm32.whl", "browser-runtime-64159465862d9af3a27b/pyodide/orjson-3.11.8-cp314-cp314-pyemscripten_2026_0_wasm32.whl", "browser-runtime-64159465862d9af3a27b/pyodide/pillow-12.2.0-cp314-cp314-pyemscripten_2026_0_wasm32.whl", "browser-runtime-64159465862d9af3a27b/pyodide/pycparser-3.0-py3-none-any.whl", "browser-runtime-64159465862d9af3a27b/pyodide/pydantic-2.12.5-py3-none-any.whl", "browser-runtime-64159465862d9af3a27b/pyodide/pydantic_core-2.41.5-cp314-cp314-pyemscripten_2026_0_wasm32.whl", "browser-runtime-64159465862d9af3a27b/pyodide/pyodide-lock.json", "browser-runtime-64159465862d9af3a27b/pyodide/pyodide.asm.mjs", "browser-runtime-64159465862d9af3a27b/pyodide/pyodide.asm.wasm", "browser-runtime-64159465862d9af3a27b/pyodide/pyodide.mjs", "browser-runtime-64159465862d9af3a27b/pyodide/python_stdlib.zip", "browser-runtime-64159465862d9af3a27b/pyodide/pyyaml-6.0.3-cp314-cp314-pyemscripten_2026_0_wasm32.whl", "browser-runtime-64159465862d9af3a27b/pyodide/six-1.17.0-py2.py3-none-any.whl", "browser-runtime-64159465862d9af3a27b/pyodide/typing_extensions-4.15.0-py3-none-any.whl", "browser-runtime-64159465862d9af3a27b/pyodide/typing_inspection-0.4.2-py3-none-any.whl", "browser-runtime-64159465862d9af3a27b/python-worker.mjs", "browser-runtime-64159465862d9af3a27b/wsgi_adapter.py"];
/* The build prepends the version and exact asset allowlist. */
const PREFIX = 'fwmigrate-static-' + self.registration.scope + ':';
const CACHE = PREFIX + RUNTIME_VERSION;
const allowed = new Set(STATIC_ASSETS.map(path => new URL(path, self.registration.scope).href));
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil((async () => {
  try {
    for (const key of await caches.keys()) {
      if (key.startsWith(PREFIX) && key !== CACHE) await caches.delete(key);
    }
  } catch { /* Storage is optional. */ }
  await self.clients.claim();
})()));
self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET' || !allowed.has(request.url)) return;
  event.respondWith((async () => {
    let cache;
    try {
      cache = await caches.open(CACHE);
      const hit = await cache.match(request);
      if (hit) return hit;
    } catch {}
    const response = await fetch(request);
    if (cache && response.ok && response.type !== 'opaque' && !response.redirected) {
      try { await cache.put(request, response.clone()); } catch {}
    }
    return response;
  })());
});
