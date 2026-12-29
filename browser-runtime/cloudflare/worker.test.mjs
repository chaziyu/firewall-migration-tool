import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import worker from './worker.mjs';
import policy from '../security-policy.json' with { type: 'json' };

const request = (path, country, init = {}) => {
  const req = new Request('https://fmt.example' + path, init);
  if (country !== undefined) Object.defineProperty(req, 'cf', { value: { country } });
  return req;
};

function fixture(status = 200) {
  const calls = [];
  return { calls, env: { ASSETS: { async fetch(req) {
    calls.push(req);
    return new Response(status === 304 || req.method === 'HEAD' ? null : 'asset', {
      status, headers: { 'Content-Type': 'application/wasm', ETag: '"asset"' },
    });
  } } } };
}

function verifyHeaders(response) {
  assert.equal(response.headers.get('Content-Security-Policy'), policy.contentSecurityPolicy + "; frame-ancestors 'none'");
  assert.equal(response.headers.get('X-Frame-Options'), 'DENY');
  assert.equal(response.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(response.headers.get('Referrer-Policy'), 'no-referrer');
  assert.equal(response.headers.get('Permissions-Policy'), 'camera=(), microphone=(), geolocation=()');
  assert.equal(response.headers.get('Cross-Origin-Resource-Policy'), 'same-origin');
  assert.equal(response.headers.get('Strict-Transport-Security'), 'max-age=31536000');
}

test('every asset path fails closed outside Malaysia, even with forged headers', async () => {
  const { env, calls } = fixture();
  for (const country of ['SG', 'US', 'XX', 'T1', '', undefined]) {
    for (const path of ['/', '/index.html', '/version.json', '/runtime/core.wasm', '/engine/worker.mjs', '/assets/app.js', '/manifest.webmanifest', '/lifecycle/manifest.json', '/lifecycle/fortigate_lifecycle.json']) {
      const response = await worker.fetch(request(path, country, { headers: { 'CF-IPCountry': 'MY', 'X-Forwarded-For': '1.2.3.4' } }), env);
      assert.equal(response.status, 403);
      assert.equal(response.headers.get('Cache-Control'), 'no-store');
      verifyHeaders(response);
    }
  }
  assert.equal(calls.length, 0);
});

test('Malaysia can retrieve assets with security headers and unchanged MIME, ETag and body', async () => {
  const { env, calls } = fixture();
  const req = request('/runtime/core.wasm', 'MY');
  const response = await worker.fetch(req, env);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('Content-Type'), 'application/wasm');
  assert.equal(response.headers.get('ETag'), '"asset"');
  assert.equal(response.headers.get('Cache-Control'), 'private, no-cache');
  assert.equal(await response.text(), 'asset');
  assert.equal(calls[0], req);
  verifyHeaders(response);
});

test('HEAD, missing assets, conditional responses and write methods', async () => {
  for (const status of [200, 304, 404]) {
    const { env } = fixture(status);
    const response = await worker.fetch(request('/asset', 'MY', { method: 'HEAD' }), env);
    assert.equal(response.status, status);
    assert.equal(await response.text(), '');
    verifyHeaders(response);
  }
  const { env, calls } = fixture();
  for (const method of ['POST', 'PUT', 'DELETE', 'OPTIONS']) {
    const response = await worker.fetch(request('/api/upload', 'MY', { method }), env);
    assert.equal(response.status, 405);
    assert.equal(response.headers.get('Allow'), 'GET, HEAD');
    verifyHeaders(response);
  }
  assert.equal(calls.length, 0);
});

test('all static assets must pass the Worker and version previews stay disabled', () => {
  const config = readFileSync(new URL('../../wrangler.toml', import.meta.url), 'utf8');
  assert.match(config, /^run_worker_first = true$/m);
  assert.match(config, /^preview_urls = false$/m);
  assert.match(config, /^binding = "ASSETS"$/m);
});

test('mutable entry points are never stored; asset revalidation retains cache policy', async () => {
  for (const status of [200, 304]) {
    for (const path of ['/', '/index.html', '/version.json', '/lifecycle/manifest.json', '/static-cache.js', '/startup.js', '/theme-init.js']) {
      const { env } = fixture(status);
      const response = await worker.fetch(request(path, 'MY'), env);
      assert.equal(response.headers.get('Cache-Control'), 'no-store', path);
      verifyHeaders(response);
    }
    for (const path of ['/runtime/core.wasm', '/lifecycle/fortigate_lifecycle.json', '/fonts/dm-sans.ttf', '/assets/unhashed.js']) {
      const { env } = fixture(status);
      const response = await worker.fetch(request(path, 'MY'), env);
      assert.equal(response.headers.get('Cache-Control'), 'private, no-cache', path);
    }
    for (const path of [
      '/assets/app-BbcYbmeC.js',
      '/assets/index-D_2SX_wg.css',
      '/assets/fortigate-T56S6SJF.png',
      '/runtime/pyodide-314.0.8-0123456789abcdef/pyodide.asm.wasm',
      '/packages/core-0123456789abcdef.zip',
      '/engine/0123456789abcdef0123/bootstrap.js',
    ]) {
      const { env } = fixture(status);
      const response = await worker.fetch(request(path, 'MY'), env);
      assert.equal(response.headers.get('Cache-Control'), 'private, max-age=31536000, immutable', path);
    }
  }
  const { env } = fixture(404);
  assert.equal((await worker.fetch(request('/assets/missing.js', 'MY'), env)).headers.get('Cache-Control'), 'no-store');
});

test('service worker does not force activation over a live workspace or intercept entry navigations', () => {
  const source = readFileSync(new URL('../static-cache.js', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /self\.skipWaiting\s*\(/);
  assert.match(source, /request\.mode === 'navigate'/);
  assert.match(source, /request\.cache === 'reload'/);
});
