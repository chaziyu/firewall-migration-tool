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
