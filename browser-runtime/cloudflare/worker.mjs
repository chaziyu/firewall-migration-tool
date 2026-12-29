import policy from '../security-policy.json' with { type: 'json' };

// Use only Cloudflare's trusted edge metadata; never client-supplied headers.
const securityHeaders = {
  'Content-Security-Policy': policy.contentSecurityPolicy + "; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Strict-Transport-Security': 'max-age=31536000',
  'X-Robots-Tag': 'noindex, nofollow',
};

const IMMUTABLE_ASSET_PATTERNS = [
  /^\/assets\/[^/]+-[A-Za-z0-9_-]{8}\.(?:js|mjs|css|png|svg|webp|woff2?)$/,
  /^\/runtime\/pyodide-[^/]+-[0-9a-f]{16}\//,
  /^\/packages\/[a-z0-9-]+-[0-9a-f]{16}\.zip$/,
  /^\/engine\/[0-9a-f]{20}\//,
];

function isImmutableAsset(pathname) {
  return IMMUTABLE_ASSET_PATTERNS.some((pattern) => pattern.test(pathname));
}

function secure(response, pathname = '') {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(securityHeaders)) headers.set(name, value);
  // HTML and mutable entry points must always come from the current deployment.
  // Keep conditional responses consistent with the original asset response.
  const fresh = pathname === '/' || pathname.endsWith('.html') ||
    ['/version.json', '/lifecycle/manifest.json', '/static-cache.js', '/startup.js', '/theme-init.js'].includes(pathname) ||
    (headers.get('Content-Type') || '').includes('text/html');
  const cacheable = pathname && (response.ok || response.status === 304) && !fresh;
  const cacheControl = !cacheable
    ? 'no-store'
    : isImmutableAsset(pathname)
      ? 'private, max-age=31536000, immutable'
      : 'private, no-cache';
  headers.set('Cache-Control', cacheControl);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function deny(request, status, message, extra = {}) {
  return secure(new Response(request.method === 'HEAD' ? null : message, {
    status, headers: { 'Content-Type': 'text/plain; charset=utf-8', ...extra },
  }));
}

export default {
  async fetch(request, env) {
    if (request.cf?.country !== 'MY') {
      return deny(request, 403, 'Firewall Migration Tool is available only from Malaysia.');
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return deny(request, 405, 'Method not allowed.', { Allow: 'GET, HEAD' });
    }
    // No request is forwarded to any remote application backend.
    const pathname = new URL(request.url).pathname;
    return secure(await env.ASSETS.fetch(request), pathname);
  },
};
