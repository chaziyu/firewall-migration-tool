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

function secure(response, allowed = false) {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(securityHeaders)) headers.set(name, value);
  // Revalidate network requests; never share a country-dependent response.
  // The existing explicit PWA asset cache remains local to the device.
  headers.set('Cache-Control', allowed && response.ok ? 'private, no-cache' : 'no-store');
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
    return secure(await env.ASSETS.fetch(request), true);
  },
};
