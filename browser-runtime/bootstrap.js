/* Only loaded in the generated Pages build. Never forward an API request to the network. */
(() => {
  'use strict';
  const script = document.currentScript;
  const originalFetch = globalThis.fetch.bind(globalThis);
  const pending = new Map();
  let sequence = 0;
  let worker;
  let failed = false;
  let resolveReady, rejectReady;
  const ready = new Promise((resolve, reject) => { resolveReady = resolve; rejectReady = reject; });
  ready.catch(() => {});
  const failure = () => {
    if (failed) return;
    failed = true;
    worker?.terminate();
    const error = new Error('Local Python runtime unavailable. Reload the page to retry.');
    rejectReady(error);
    for (const item of pending.values()) item.reject(error);
    pending.clear();
    const show = () => {
      const notice = document.createElement('p');
      notice.setAttribute('role', 'alert');
      notice.textContent = error.message;
      document.body.prepend(notice);
    };
    if (document.body) show(); else document.addEventListener('DOMContentLoaded', show, {once: true});
  };
  const responseError = (message, status = 503) => new Response(
    JSON.stringify({success: false, ok: false, error: message}),
    {status, headers: {'Content-Type': 'application/json', 'Cache-Control': 'no-store'}}
  );
  globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const api = url.origin === location.origin && /^\/api(?:\/|$)/.test(url.pathname);
    if (!api) {
      // This experimental static app never needs to send uploads to a remote server.
      if (url.origin !== location.origin || !['GET', 'HEAD'].includes(request.method)) {
        return responseError('Network requests are unavailable in the static build.', 403);
      }
      return originalFetch(request);
    }
    request.signal.throwIfAborted();
    try { await ready; } catch { return responseError('Local Python runtime is unavailable.'); }
    request.signal.throwIfAborted();
    if (failed) return responseError('Local Python runtime is unavailable.');
    const body = await request.arrayBuffer();
    request.signal.throwIfAborted();
    const id = ++sequence;
    return new Promise((resolve, reject) => {
      const cleanup = () => request.signal.removeEventListener('abort', abort);
      const abort = () => { pending.delete(id); cleanup(); reject(new DOMException('Request aborted', 'AbortError')); };
      pending.set(id, {
        resolve: value => { cleanup(); resolve(value); },
        reject: error => { cleanup(); reject(error); },
      });
      request.signal.addEventListener('abort', abort, {once: true});
      if (request.signal.aborted) { abort(); return; }
      try {
        worker.postMessage({id, path: url.pathname + url.search, method: request.method,
          headers: [...request.headers], body}, [body]);
      } catch (error) {
        pending.delete(id); cleanup(); reject(error);
      }
    });
  };
  try {
    worker = new Worker(new URL('python-worker.mjs', script.src), {type: 'module'});
    worker.addEventListener('error', failure);
    worker.addEventListener('messageerror', failure);
    worker.addEventListener('message', ({data}) => {
      if (data.type === 'ready') { resolveReady(); return; }
      if (data.type === 'failed') { failure(); return; }
      const item = pending.get(data.id);
      if (!item) return;
      pending.delete(data.id);
      if (data.error) { item.resolve(responseError('Local API request failed.', 500)); return; }
      try {
        const empty = [204, 205, 304].includes(data.status);
        item.resolve(new Response(empty ? null : data.body,
          {status: data.status, headers: data.headers}));
      } catch (error) { item.reject(error); }
    });
    setTimeout(() => { if (!failed) ready.then(() => {}, failure); }, 0);
    const timeout = setTimeout(failure, 180000);
    ready.then(() => clearTimeout(timeout), () => clearTimeout(timeout));
    addEventListener('pagehide', event => { if (!event.persisted) worker.terminate(); });
  } catch { failure(); }
})();
