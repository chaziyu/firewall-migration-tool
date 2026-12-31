/* Only loaded in the generated static web build. Never forward an API request to the network. */
(() => {
  'use strict';
  const script = document.currentScript;
  const originalFetch = globalThis.fetch.bind(globalThis);
  const workerUrl = new URL('python-worker.mjs', script.src);
  // static-cache.js lives at the app root (two levels above engine/<hash>/bootstrap.js).
  const swUrl = new URL('../../static-cache.js', script.src);
  if ('serviceWorker' in navigator && globalThis.isSecureContext) {
    navigator.serviceWorker.register(swUrl, {updateViaCache: 'none'}).catch(() => {});
  }

  const pending = new Map();
  let sequence = 0;
  let workerGeneration = 0;
  const markerKey = 'fwmigrate-browser-operation-v1';
  const stages = new Set(['startup', 'preview', 'conversion', 'export', 'analysis']);
  const operations = new Map();
  const timings = [];
  let startupInProgress = true;

  const readMarker = () => { try { return sessionStorage.getItem(markerKey); } catch { return null; } };
  const writeMarker = () => {
    try {
      const stage = startupInProgress ? 'startup' : [...operations.values()].at(-1);
      if (stage) sessionStorage.setItem(markerKey, stage);
      else sessionStorage.removeItem(markerKey);
    } catch { /* Storage is optional; do not block the runtime. */ }
  };
  const clearMarker = () => { try { sessionStorage.removeItem(markerKey); } catch {} };

  const previousStage = readMarker();
  const navigation = performance.getEntriesByType('navigation')[0];
  if (stages.has(previousStage) && navigation?.type !== 'back_forward') {
    const show = () => {
      const notice = document.createElement('p');
      notice.setAttribute('role', 'status');
      notice.dataset.browserRecovery = 'true';
      notice.textContent = 'The previous local operation (' + previousStage + ') was interrupted. The browser may have reloaded or run out of memory. Re-select your file, or use the desktop app for large configurations.';
      document.body.prepend(notice);
    };
    if (document.body) show(); else document.addEventListener('DOMContentLoaded', show, {once: true});
  }

  // Only fixed stage names and numeric timings; no paths, filenames, configs,
  // credentials or response bodies are retained or transmitted.
  const stageOf = path => (path === '/api/conversion' || path.startsWith('/api/conversion/')) ? 'conversion' :
    path.startsWith('/api/preview') ? 'preview' : path.startsWith('/api/extract') ? 'export' : 'analysis';
  Object.defineProperty(globalThis, 'fwmigrateBrowserDiagnostics', {
    value: () => timings.map(row => ({...row})),
  });

  let worker = null;
  let failed = false;
  let ready = null;
  let resolveReady = null;
  let rejectReady = null;
  let startupTimeout = null;
  let healthTimeout = null;
  let healthSequence = 0;
  let lastHidden = document.hidden ? Date.now() : null;
  let status = 'starting';
  const publishStatus = next => {
    status = next;
    dispatchEvent(new Event('fwmigrate:browser-runtime-status'));
  };
  Object.defineProperty(globalThis, 'fwmigrateBrowserRuntimeStatus', {value: () => status});
  const clearHealth = () => {
    if (healthTimeout !== null) clearTimeout(healthTimeout);
    healthTimeout = null;
  };

  // Measure request deadlines only while the tab is visible. A sleeping tab
  // must not immediately time out healthy work when its timers resume.
  const REQUEST_TIMEOUT = 10 * 60 * 1000;
  const armDeadline = item => {
    if (document.hidden || item.timer !== null) return;
    item.started = performance.now();
    item.timer = setTimeout(() => {
      item.timer = null;
      if (document.hidden) return;
      if (item.generation === workerGeneration) failure(workerGeneration, 'timeout');
    }, item.remaining);
  };
  const pauseDeadline = item => {
    if (item.timer === null) return;
    clearTimeout(item.timer);
    item.timer = null;
    item.remaining = Math.max(1, item.remaining - (performance.now() - item.started));
  };

  const clearStartupTimeout = () => {
    if (startupTimeout !== null) {
      clearTimeout(startupTimeout);
      startupTimeout = null;
    }
  };

  const rejectAllPending = error => {
    for (const item of pending.values()) item.reject(error);
    pending.clear();
    operations.clear();
  };

  const failure = (gen, reason = 'failed') => {
    if (gen !== workerGeneration || failed) return;
    failed = true;
    clearStartupTimeout();
    clearHealth();
    worker?.terminate();
    worker = null;
    startupInProgress = false;
    const error = new Error('Local Python runtime unavailable. Restart the local engine to retry.');
    rejectAllPending(error);
    writeMarker();
    rejectReady?.(error);
    publishStatus(reason);
  };

  const spawnWorker = () => {
    const gen = ++workerGeneration;
    failed = false;
    startupInProgress = true;
    clearStartupTimeout();
    clearHealth();
    publishStatus('starting');
    ready = new Promise((resolve, reject) => { resolveReady = resolve; rejectReady = reject; });
    ready.catch(() => {});
    writeMarker();
    try {
      const instance = new Worker(workerUrl, {type: 'module'});
      worker = instance;
      instance.addEventListener('error', event => {
        // Module loading failures occur before the worker's own startup handler.
        console.error('Static Web worker failed to load');
        failure(gen);
      });
      instance.addEventListener('messageerror', () => failure(gen));
      instance.addEventListener('message', ({data}) => {
        if (gen !== workerGeneration) return;
        if (data.type === 'ready') {
          clearStartupTimeout();
          if (data.metrics) timings.push({stage: 'startup', ...data.metrics});
          startupInProgress = false;
          writeMarker();
          resolveReady();
          publishStatus('ready');
          return;
        }
        if (data.type === 'failed') { failure(gen); return; }
        if (data.type === 'pong') {
          if (data.id === healthSequence) {
            clearHealth();
            if (status === 'unresponsive') publishStatus('ready');
          }
          return;
        }
        if (data.type === 'archive-progress') {
          const item = pending.get(data.id);
          if (item) dispatchEvent(new CustomEvent('fwmigrate-archive-progress', {detail: {stage: data.stage, fraction: data.fraction, token: item.progressToken}}));
          return;
        }
        const stage = operations.get(data.id);
        operations.delete(data.id);
        writeMarker();
        if (stage && data.metrics) {
          timings.push({stage, ...data.metrics, status: data.status});
          if (timings.length > 40) timings.shift();
        }
        if (status === 'unresponsive') publishStatus('ready');
        const item = pending.get(data.id);
        if (!item) return;
        pending.delete(data.id);
        if (data.error) {
          const messages = {
            wasm: 'Required local processing engine could not load. Retry or reload the page.',
            documents: 'Required document export package could not load.',
            mount: 'Unable to access the selected file. Re-select it and retry.',
            dispatch: 'Local configuration processing failed. Retry or use the desktop application.',
            response: 'Unable to prepare the local report. Try the desktop application for large configurations.',
            cleanup: 'Local runtime cleanup failed. Restart the engine before retrying.',
            runtime: 'Local Python runtime failed. Restart the engine before retrying.',
          };
          const code = Object.hasOwn(messages, data.error) ? data.error : 'runtime';
          timings.push({stage: stage || 'analysis', errorCode: 'browser_' + code});
          if (timings.length > 40) timings.shift();
          item.resolve(responseError(messages[code] + ' [browser_' + code + ']', code === 'wasm' || code === 'runtime' ? 503 : 500));
          if (code === 'runtime' || code === 'cleanup') failure(gen);
          return;
        }
        try {
          const empty = [204, 205, 304].includes(data.status);
          item.resolve(new Response(empty ? null : data.body,
            {status: data.status, headers: data.headers}));
        } catch (error) { item.reject(error); }
      });
      startupTimeout = setTimeout(() => failure(gen), 180000);
    } catch {
      failure(gen);
    }
  };

  // Explicit workspace reset terminates the worker to reclaim WASM linear memory,
  // then starts a fresh worker immediately for the next configuration.
  Object.defineProperty(globalThis, 'fwmigrateResetBrowserWorker', {
    value: () => {
      clearStartupTimeout();
      clearHealth();
      const prev = worker;
      worker = null;
      workerGeneration += 1;
      rejectAllPending(new DOMException('Workspace reset', 'AbortError'));
      rejectReady?.(new DOMException('Workspace reset', 'AbortError'));
      prev?.terminate();
      timings.length = 0;
      clearMarker();
      spawnWorker();
      return true;
    },
  });

  const responseError = (message, status = 503) => new Response(
    JSON.stringify({success: false, ok: false, error: message}),
    {status, headers: {'Content-Type': 'application/json', 'Cache-Control': 'no-store'}}
  );

  globalThis.fetch = async (input, init) => {
    // Preserve File references before Request serializes a multipart or raw body.
    const target = new URL(input instanceof Request ? input.url : input, location.href);
    const mountable = target.origin === location.origin && (init?.method || 'GET').toUpperCase() === 'POST';
    let mountedFile = null, form = null;
    if (mountable && ['/api/fmc-backup/upload', '/api/checkpoint-backup/upload', '/api/tsf/upload'].includes(target.pathname) && init?.body instanceof File) {
      mountedFile = init.body;
      form = {filename: mountedFile.name};
    } else if (mountable && ['/api/preview', '/api/source/sanitize', '/api/fortigate/portable-cli', '/api/source/config-diff'].includes(target.pathname) && init?.body instanceof FormData) {
      const file = init.body.get(target.pathname === '/api/source/config-diff' ? 'compare_file' : 'file');
      if (file instanceof File) {
        mountedFile = file;
        form = {filename: file.name};
        for (const [key, value] of init.body) if (typeof value === 'string') form[key] = value;
      }
    }
    const request = new Request(input, mountedFile ? {...init, body: undefined} : init);
    const url = new URL(request.url);
    // Public CVE reference data only: fixed paths, no credentials, query, body or redirects.
    if (url.origin === 'https://security-cve-api.23120943.workers.dev') {
      const allowed = /^\/(?:manifest\.json|releases\/[a-f0-9]{64}\/index\.json)$/.test(url.pathname);
      if (!allowed || request.method !== 'GET' || url.search || url.hash || url.username || url.password) {
        return responseError('CVE reference request is not allowed.', 403);
      }
      return originalFetch(url.href, {method: 'GET', credentials: 'omit', redirect: 'error',
        referrerPolicy: 'no-referrer', cache: 'no-cache', signal: request.signal});
    }
    if (url.origin === 'https://chaziyu.github.io' && url.pathname.startsWith('/security-cve-monitor/')) {
      return responseError('Legacy CVE reference requests are not allowed.', 403);
    }
    const api = url.origin === location.origin && /^\/api(?:\/|$)/.test(url.pathname);
    if (!api) {
      // Static web mode never forwards uploads or API requests to a remote server.
      if (url.origin !== location.origin || !['GET', 'HEAD'].includes(request.method)) {
        return responseError('Network requests are unavailable in the static build.', 403);
      }
      return originalFetch(request);
    }
    request.signal.throwIfAborted();
    try { await ready; } catch { return responseError('Local Python runtime is unavailable.'); }
    request.signal.throwIfAborted();
    if (failed || !worker) return responseError('Local Python runtime is unavailable.');
    // Keep non-mounted transport bounded before allocating the combined body.
    if (!mountedFile && init?.body instanceof FormData) {
      let fileBytes = 0;
      for (const value of init.body.values()) if (value instanceof Blob) fileBytes += value.size;
      if (fileBytes > 64 * 1024 * 1024) return responseError('Browser request exceeds 64 MiB.', 413);
    }
    if (!mountedFile && init?.body instanceof Blob && init.body.size > 64 * 1024 * 1024) {
      return responseError('Browser request exceeds 64 MiB.', 413);
    }
    const requestGeneration = workerGeneration;
    const body = mountedFile ? new ArrayBuffer(0) : await request.arrayBuffer();
    if (requestGeneration !== workerGeneration || failed || !worker) return responseError('Local engine changed. Retry the operation.');
    request.signal.throwIfAborted();
    if (body.byteLength > 64 * 1024 * 1024) {
      return responseError('Browser request exceeds 64 MiB. Use the desktop application.', 413);
    }
    const id = ++sequence;
    const activeWorker = worker;
    // Do not mistake legitimate compute for a failed idle health probe.
    clearHealth();
    return new Promise((resolve, reject) => {
      const item = {
        timer: null, remaining: REQUEST_TIMEOUT, started: 0, generation: requestGeneration,
        progressToken: ['/api/fmc-backup/upload', '/api/fmc-backup/select'].includes(url.pathname) ? request.headers.get('X-FMC-Progress-Request') : null,
        resolve: value => { cleanup(); resolve(value); },
        reject: error => { cleanup(); reject(error); },
      };
      const cleanup = () => {
        pauseDeadline(item);
        request.signal.removeEventListener('abort', abort);
      };
      const abort = () => {
        pending.delete(id);
        operations.delete(id);
        writeMarker();
        cleanup();
        if ((mountedFile || url.pathname === '/api/fmc-backup/select') && requestGeneration === workerGeneration) {
          globalThis.fwmigrateResetBrowserWorker();
        } else { try { activeWorker.postMessage({type: 'cancel', id}); } catch {} }
        reject(new DOMException('Request aborted', 'AbortError'));
      };
      pending.set(id, item);
      request.signal.addEventListener('abort', abort, {once: true});
      if (request.signal.aborted) { abort(); return; }
      try {
        operations.set(id, stageOf(url.pathname));
        writeMarker();
        activeWorker.postMessage({id, path: url.pathname + url.search, method: request.method,
          headers: [...request.headers], body, mountedFile, form}, [body]);
        armDeadline(item);
      } catch (error) {
        operations.delete(id);
        writeMarker();
        pending.delete(id);
        cleanup();
        reject(error);
        failure(requestGeneration);
      }
    });
  };

  // Probe once on foreground return, not periodically in the background.
  // Busy workers are covered by their own bounded request deadlines.
  function checkIdleWorker() {
    if (document.hidden || !['ready', 'unresponsive'].includes(status) || pending.size || healthTimeout !== null || !worker) return;
    const gen = workerGeneration;
    const id = ++healthSequence;
    healthTimeout = setTimeout(() => {
      healthTimeout = null;
      if (gen === workerGeneration && !document.hidden && !pending.size && !failed) publishStatus('unresponsive');
    }, 30_000);
    try { worker.postMessage({type: 'ping', id}); } catch { failure(gen); }
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      lastHidden = Date.now();
      clearHealth();
      for (const item of pending.values()) pauseDeadline(item);
    } else {
      for (const item of pending.values()) armDeadline(item);
      const idle = lastHidden !== null && Date.now() - lastHidden >= 60_000;
      lastHidden = null;
      if (idle) checkIdleWorker();
    }
  });

  spawnWorker();
  addEventListener('pagehide', event => {
    clearMarker();
    if (!event.persisted) worker?.terminate();
  });
  addEventListener('pageshow', event => {
    if (event.persisted) {
      writeMarker();
      for (const item of pending.values()) armDeadline(item);
      checkIdleWorker();
    }
  });
})();
