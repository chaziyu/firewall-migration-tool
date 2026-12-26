import test from 'node:test'
import assert from 'node:assert/strict'
import { apiFetch, postBlob, postForm, postJson, postJsonDeduplicated, RequestError } from '../../src/api/client.ts'

test('capabilities readiness is distinct from the first successful feature API operation', async (context) => {
  const originalWindow = globalThis.window
  const startupMarks = []
  globalThis.window = { pywebview: { api: {
    startup_trace_enabled: true,
    startup_mark: async (name) => startupMarks.push(name),
  } } }
  performance.clearMarks('fwmigrate:first_backend_operation_success')
  const fetch = context.mock.method(globalThis, 'fetch', async () => new Response('{}', { status: 200 }))
  try {
    await apiFetch('/api/capabilities')
    assert.equal(performance.getEntriesByName('fwmigrate:first_backend_operation_success').length, 0)
    fetch.mock.mockImplementation(async () => new Response('{}', { status: 503 }))
    await apiFetch('/api/vendors')
    assert.equal(performance.getEntriesByName('fwmigrate:first_backend_operation_success').length, 0)
    fetch.mock.mockImplementation(async () => new Response('{}', { status: 200 }))
    await apiFetch('/api/vendors')
    await Promise.resolve()
    assert.equal(performance.getEntriesByName('fwmigrate:first_backend_operation_success').length, 1)
    assert.deepEqual(startupMarks, ['first_backend_operation_success'])
  } finally {
    performance.clearMarks('fwmigrate:first_backend_operation_success')
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
  }
})

test('ordinary API errors and success keep their contract', async (context) => {
  context.mock.method(globalThis, 'fetch', async () => ({ ok: false, status: 400,
    json: async () => ({ success: false, error: 'Missing artifact' }) }))
  await assert.rejects(postJson('/api/migration/download', {}), /Missing artifact/)
  globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ success: true }) })
  assert.deepEqual(await postJson('/api/migration/download', {}), { success: true })
})

test('API transport uses same-origin paths', async (context) => {
  context.mock.method(globalThis, 'fetch', async (url, init) => {
    assert.equal(url, '/api/vendors')
    assert.deepEqual(init, {})
    return { ok: true, status: 200, json: async () => ({ sources: [] }) }
  })

  await apiFetch('/api/vendors')
})

for (const [name, request] of [
  ['JSON', () => postJson('/api/migration/design/prepare', {})],
  ['form', () => postForm('/api/preview', new FormData())],
  ['download', () => postBlob('/api/migration/bundle', {})],
]) {
  test(`${name} requests report an HTML gateway failure without exposing its body or retrying`, async (context) => {
    const fetch = context.mock.method(globalThis, 'fetch', async () => new Response(
      '<html>PRIVATE-UPSTREAM-DIAGNOSTIC</html>', { status: 502, headers: { 'Content-Type': 'text/html' } }))
    await assert.rejects(request(), (error) => {
      assert.ok(error instanceof RequestError)
      assert.equal(error.message, 'Request failed (502)')
      assert.deepEqual(error.details, {})
      assert.ok(!error.message.includes('PRIVATE-UPSTREAM-DIAGNOSTIC'))
      return true
    })
    assert.equal(fetch.mock.callCount(), 1)
  })
}

test('invalid successful JSON responses are errors rather than successful workflow data', async (context) => {
  context.mock.method(globalThis, 'fetch', async () => new Response('<html>PRIVATE-UPSTREAM-DIAGNOSTIC</html>', { status: 200 }))
  await assert.rejects(postJson('/api/migration/design/prepare', {}), (error) => {
    assert.ok(error instanceof RequestError)
    assert.equal(error.message, 'Server returned an invalid JSON response (200)')
    return true
  })
})

test('interrupted response reads retain their original abort error', async (context) => {
  const interrupted = new DOMException('Request was aborted', 'AbortError')
  context.mock.method(globalThis, 'fetch', async () => ({ ok: true, status: 200, json: async () => { throw interrupted } }))
  await assert.rejects(postJson('/api/migration/design/prepare', {}), (error) => error === interrupted)
})

test('JSON requests forward their abort signal to fetch', async (context) => {
  const controller = new AbortController()
  context.mock.method(globalThis, 'fetch', async (_url, init) => {
    assert.equal(init.signal, controller.signal)
    return new Response(JSON.stringify({ success: true }), { status: 200 })
  })
  await postJson('/api/preview/section', {}, controller.signal)
})

test('identical source JSON requests share only the in-flight request', async (context) => {
  let resolveResponse
  const responseReady = new Promise((resolve) => { resolveResponse = resolve })
  const fetch = context.mock.method(globalThis, 'fetch', async () => {
    await responseReady
    return new Response(JSON.stringify({ success: true }), { status: 200 })
  })

  const first = postJsonDeduplicated('/api/preview/section', { source_digest: 'digest' }, 'fortigate:digest')
  const second = postJsonDeduplicated('/api/preview/section', { source_digest: 'digest' }, 'fortigate:digest')
  assert.equal(first, second)
  assert.equal(fetch.mock.callCount(), 1)

  resolveResponse()
  assert.deepEqual(await first, { success: true })

  await postJsonDeduplicated('/api/preview/section', { source_digest: 'digest' }, 'fortigate:digest')
  assert.equal(fetch.mock.callCount(), 2)
})

test('source JSON requests with abort signals keep independent cancellation', async (context) => {
  const calls = []
  context.mock.method(globalThis, 'fetch', async (_path, init) => {
    calls.push(init.signal)
    return new Response(JSON.stringify({ success: true }), { status: 200 })
  })
  const first = new AbortController()
  const second = new AbortController()

  await Promise.all([
    postJsonDeduplicated('/api/preview/section', {}, 'fortigate:digest', first.signal),
    postJsonDeduplicated('/api/preview/section', {}, 'fortigate:digest', second.signal),
  ])

  assert.deepEqual(calls, [first.signal, second.signal])
})

test('successful binary downloads do not require JSON parsing', async (context) => {
  const bytes = new Uint8Array([80, 75, 3, 4])
  context.mock.method(globalThis, 'fetch', async () => new Response(bytes, { status: 200, headers: { 'Content-Type': 'application/zip' } }))
  const blob = await postBlob('/api/migration/bundle', {})
  assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), bytes)
})

test('Excel downloads reject successful HTML/JSON, missing types, and empty bodies', async (context) => {
  const options = { contentTypes: ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'application/octet-stream'], requireNonEmpty: true }
  const fetch = context.mock.method(globalThis, 'fetch', async () => {})
  for (const type of ['text/html', 'application/json', '']) {
    fetch.mock.mockImplementation(async () => new Response('PRIVATE-UPSTREAM-BODY', { headers: { 'Content-Type': type } }))
    await assert.rejects(postBlob('/api/extract/excel', {}, options), (error) => {
      assert.match(error.message, /unexpected download format/)
      assert.ok(!error.message.includes('PRIVATE-UPSTREAM-BODY'))
      return true
    })
  }
  fetch.mock.mockImplementation(async () => new Response('', { headers: { 'Content-Type': options.contentTypes[0] } }))
  await assert.rejects(postBlob('/api/extract/excel', {}, options), /empty download/)
  fetch.mock.mockImplementation(async () => new Response('PK workbook', { headers: { 'Content-Type': 'application/octet-stream' } }))
  assert.equal(await (await postBlob('/api/extract/excel', {}, options)).text(), 'PK workbook')
})

test('download abort signals reach fetch and a pre-aborted request never serializes or sends', async (context) => {
  const controller = new AbortController()
  const fetch = context.mock.method(globalThis, 'fetch', async (_path, init) => {
    assert.equal(init.signal, controller.signal)
    return new Response('workbook')
  })
  await postBlob('/api/extract/excel', {}, { signal: controller.signal })
  controller.abort()
  await assert.rejects(postBlob('/api/extract/excel', { toJSON() { assert.fail('Must not serialize') } }, { signal: controller.signal }), { name: 'AbortError' })
  assert.equal(fetch.mock.callCount(), 1)
})


test('conversion API client calls unified /api/conversion endpoints and binds export revision', async (context) => {
  const { startConversion, patchConversion, exportConversion } = await import('../../src/features/conversion/conversionApi.ts')
  const calls = []
  context.mock.method(globalThis, 'fetch', async (url, init) => {
    calls.push({ url: String(url), method: init?.method || 'GET', body: init?.body ? JSON.parse(init.body) : undefined })
    if (String(url).includes('/export')) {
      return new Response('set address a ip-netmask 10.0.0.1/32\n', {
        status: 200,
        headers: { 'content-type': 'text/plain' },
      })
    }
    return new Response(JSON.stringify({
      conversion_id: 'conv-1',
      revision: init?.method === 'PATCH' ? 2 : 1,
      pair: 'fortigate_to_palo_alto',
      source_vendor: 'fortigate',
      target_vendor: 'palo_alto',
      target_version: '11.1',
      source_id: 'src-1',
      source_digest: 'dig-1',
      scope: 'full',
      status: 'ready',
      selected_keys: null,
      summary: { total_items: 1, counts: { converted: 1, needs_input: 0, blocked: 0, excluded: 0 }, command_count: 1, pending_mappings: 0, diagnostic_count: 0, outside_scope_counts: {}, recomputed_families: ['addresses'], reused_families: [] },
      mappings: [],
      items: [],
      diagnostics: [],
      output: { filename: 'pan.set', command_count: 1, command_sha256: 'abc', is_partial: false, export_available: true, preview_lines: ['set address a ip-netmask 10.0.0.1/32'], preview_truncated: false, offline_candidate: true, destination_verified: false },
    }), { status: init?.method === 'PATCH' ? 200 : 201, headers: { 'content-type': 'application/json' } })
  })

  const started = await startConversion({ sourceId: 'src-1', pair: 'fortigate_to_palo_alto', scope: 'full' })
  assert.equal(started.conversion_id, 'conv-1')
  assert.equal(calls[0].url, '/api/conversion')
  assert.equal(calls[0].method, 'POST')

  const patched = await patchConversion('conv-1', { revision: 1, mappings: { k: 'v' } })
  assert.equal(patched.revision, 2)
  assert.equal(calls[1].url, '/api/conversion/conv-1')
  assert.equal(calls[1].method, 'PATCH')

  const exported = await exportConversion('conv-1', 2, 'commands')
  assert.equal(await exported.blob.text(), 'set address a ip-netmask 10.0.0.1/32\n')
  assert.equal(calls[2].url, '/api/conversion/conv-1/export?revision=2&format=commands')
})


test('postMigrationJson sends source and target digests, rehydrates on 410, and rejects stale reset responses', async (context) => {
  const { postMigrationJson, rememberSourceDigest, resetSourceSessionState } = await import('../../src/api/client.ts')
  resetSourceSessionState()
  const source = { vendor: 'fortigate', source_text: 'fg', source_name: 'fg.conf' }
  const target = { vendor: 'palo_alto', source_text: 'pa', source_name: 'pa.xml' }
  const sourceDigest = 'a'.repeat(64)
  const targetDigest = 'b'.repeat(64)
  rememberSourceDigest(source, sourceDigest)
  rememberSourceDigest(target, targetDigest)

  const bodies = []
  let call = 0
  context.mock.method(globalThis, 'fetch', async (_url, init) => {
    call += 1
    bodies.push(JSON.parse(init.body))
    if (call === 1) {
      return new Response(JSON.stringify({ success: false, error: 'expired', error_code: 'source_expired' }), { status: 410 })
    }
    return new Response(JSON.stringify({ success: true, source_digest: 'c'.repeat(64) }), { status: 200 })
  })

  const res = await postMigrationJson('/api/migration/design/prepare', source, { options: {} }, { targetSource: target })
  assert.equal(res.success, true)
  assert.equal(bodies.length, 2)
  assert.equal(bodies[0].source_digest, sourceDigest)
  assert.equal(bodies[0].target_source_digest, targetDigest)
  assert.equal(bodies[0].source, undefined)
  assert.equal(bodies[1].source.source_text, 'fg')
  assert.equal(bodies[1].target_source.source_text, 'pa')

  // Stale response after session reset must be rejected with AbortError
  context.mock.method(globalThis, 'fetch', async () => {
    resetSourceSessionState()
    return new Response(JSON.stringify({ success: true }), { status: 200 })
  })
  await assert.rejects(
    postMigrationJson('/api/migration/design/prepare', source, {}),
    { name: 'AbortError' },
  )
})
