/* The build prepends CACHE_BUCKETS with independent per-tier versions and exact allowlists. */
const scopePrefix = 'fwmigrate-static-' + self.registration.scope + ':';
const activeBuckets = new Map();
const assetToBucket = new Map();

for (const bucket of CACHE_BUCKETS) {
  const cacheName = scopePrefix + bucket.name + ':' + bucket.version;
  activeBuckets.set(cacheName, bucket);
  for (const path of bucket.assets) {
    assetToBucket.set(new URL(path, self.registration.scope).href, cacheName);
  }
}

// Let an updated worker wait until the previous build's controlled tabs close.
// Immediate activation would remove assets still referenced by a live workspace.
self.addEventListener('activate', event => event.waitUntil((async () => {
  try {
    // Only delete obsolete versions of each tier. Updating engine/ never evicts
    // cached runtime/ (Pyodide WASM) or packages/ (pure-Python dependencies).
    for (const key of await caches.keys()) {
      if (key.startsWith(scopePrefix) && !activeBuckets.has(key)) {
        await caches.delete(key);
      }
    }
  } catch { /* Storage is optional; never block activation. */ }
  await self.clients.claim();
})()));

self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET' || request.mode === 'navigate' || request.cache === 'reload' || request.cache === 'no-store') return;
  if (new URL(request.url).pathname.startsWith(new URL('lifecycle/', self.registration.scope).pathname)) return;
  const cacheName = assetToBucket.get(request.url);
  if (!cacheName) return;
  event.respondWith((async () => {
    let cache;
    try {
      cache = await caches.open(cacheName);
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
