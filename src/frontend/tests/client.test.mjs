import test from 'node:test'
import assert from 'node:assert/strict'
import { apiFetch, postBlob, postForm, postJson, RequestError } from '../src/api/client.ts'
import { resetApiTransport, setApiTransport } from '../src/api/transports/index.ts'
import { activateDesktopIpcTransportFromNative, blockDesktopHttpFallback, ipcTransport, isDesktopIpcTransportActive, runDesktopIpcTask } from '../src/api/transports/ipc.ts'
import { openFileWithDesktopApi, saveBlobWithFallback } from '../src/utils/desktop.ts'
import { loadCjs } from './testHelpers.mjs'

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

test('API client routes requests through the configured transport', async () => {
  const requests = []
  setApiTransport({
    async request(request) {
      requests.push(request)
      return new Response(JSON.stringify({ success: true }), { status: 200 })
    },
    async upload(request) {
      requests.push({ ...request, channel: 'upload' })
      return new Response(JSON.stringify({ success: true }), { status: 200 })
    },
    async download(request) {
      requests.push({ ...request, channel: 'download' })
      return new Response(JSON.stringify({ success: true }), { status: 200 })
    },
  })
  try {
    assert.deepEqual(await postJson('/api/preview/section', { section: 'addresses' }), { success: true })
    assert.equal(requests.length, 1)
    assert.equal(requests[0].path, '/api/preview/section')
    assert.equal(requests[0].init.method, 'POST')
    assert.deepEqual(JSON.parse(requests[0].init.body), { section: 'addresses' })
  } finally {
    resetApiTransport()
  }
})

test('API client keeps upload and download on their transport-specific paths', async () => {
  const requests = []
  setApiTransport({
    async request() { throw new Error('unexpected regular request') },
    async upload(request) {
      requests.push({ channel: 'upload', ...request })
      return new Response(JSON.stringify({ success: true }), { status: 200 })
    },
    async download(request) {
      requests.push({ channel: 'download', ...request })
      return new Response(new Uint8Array([80, 75]), { status: 200 })
    },
  })
  try {
    await postForm('/api/preview', new FormData())
    await postBlob('/api/extract/excel', {})
    assert.deepEqual(requests.map(({ channel, path }) => [channel, path]), [
      ['upload', '/api/preview'], ['download', '/api/extract/excel'],
    ])
  } finally {
    resetApiTransport()
  }
})

test('desktop startup keeps HTTP blocked until IPC activation succeeds', async (context) => {
  const originalWindow = globalThis.window
  let fetchCalls = 0
  context.mock.method(globalThis, 'fetch', async () => { fetchCalls += 1; throw new Error('unexpected HTTP request') })
  globalThis.window = { pywebview: { api: { backend_ready: async () => { throw new Error('launcher handshake failed') } } } }
  blockDesktopHttpFallback()
  try {
    await assert.rejects(activateDesktopIpcTransportFromNative(), /launcher handshake failed/)
    assert.equal(isDesktopIpcTransportActive(), false)
    await assert.rejects(apiFetch('/api/capabilities'), /Desktop backend is not ready/)
    assert.equal(fetchCalls, 0)
  } finally {
    resetApiTransport()
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
  }
})

test('desktop task RPC is cancelled with the same generated task ID', async () => {
  const originalWindow = globalThis.window
  const calls = []
  globalThis.window = { pywebview: { api: {
    ipc_call(method, params) {
      calls.push({ method, params })
      return new Promise(() => {})
    },
  } } }
  const controller = new AbortController()
  try {
    const task = runDesktopIpcTask('source.preview', { vendor: 'fortigate' }, controller.signal)
    controller.abort(new DOMException('Aborted', 'AbortError'))
    await assert.rejects(task, { name: 'AbortError' })
    await new Promise((resolve) => setImmediate(resolve))
    assert.deepEqual(calls.map(({ method }) => method), ['task.run', 'task.cancel'])
    assert.equal(calls[0].params.task_id, calls[1].params.task_id)
    assert.equal(calls[0].params.method, 'source.preview')
  } finally {
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
  }
})

test('desktop IPC handshake selects the transport and previews a native file by token', async () => {
  const { fetchPreviewSection, rememberSourceDigest, runPolicyLookup, saveSourceWorkbookOverDesktopIpc } = loadCjs('../src/features/source/sourceApi.ts', {
    '../../api/client': { apiFetch, postBlob, postForm, postJson, RequestError },
    '../../utils/desktop': { getDesktopApi: () => globalThis.window?.pywebview?.api ?? null },
    '../../api/transports/ipc.ts': { isDesktopIpcTransportActive, runDesktopIpcTask },
    '../migration/pairApi': {},
  })
  const calls = []
  let currentTaskMethod = ''
  let supportTaskRun = false
  let expirePolicyLookup = false
  let failUpdateCheck = false
  let restoredSource = false
  const saves = []
  globalThis.window = { pywebview: { api: {
    async open_file() {
      return { selected: true, filename: 'device.conf', file_token: 'opaque-file-token', byte_count: 4096 }
    },
    async save_artifact(artifactToken, filename) {
      saves.push({ artifactToken, filename })
      return { saved: true, filename, path: `C:\\exports\\${filename}` }
    },
    async ipc_call(method, params) {
      calls.push({ method, params })
      let result
      if (method === 'task.run') {
        currentTaskMethod = params.method
        if (expirePolicyLookup && currentTaskMethod === 'source.policy_lookup') {
          return { version: 1, id: 1, ok: false, error: {
            code: 'source_expired', message: 'Source analysis expired; reopen the configuration.',
          } }
        }
        if (failUpdateCheck && currentTaskMethod === 'update.check') {
          return { version: 1, id: 1, ok: false, error: {
            code: 'update_failed', message: 'Update check unavailable.',
          } }
        }
        if (currentTaskMethod === 'source.preview_section' && !restoredSource) {
          return { version: 1, id: 1, ok: false, error: {
            code: 'source_expired', message: 'Source analysis expired; reopen the configuration.',
          } }
        }
        if (currentTaskMethod === 'source.restore') restoredSource = true
        result = currentTaskMethod === 'source.restore'
          ? { source_digest: params.params.source.source_digest }
          : currentTaskMethod === 'update.check'
            ? { available: false }
            : currentTaskMethod === 'source.preview_section'
              ? { rows: [{ policy_id: 7, name: 'restored-policy' }] }
          : currentTaskMethod === 'source.export_excel'
            ? { artifact_token: 'opaque-artifact-token', filename: 'firewall_inventory_fortigate.xlsx' }
            : currentTaskMethod === 'migration.export'
              ? { artifact_token: 'migration-export-token', filename: 'migration.zip' }
            : currentTaskMethod === 'source.policy_lookup'
              ? { success: true, vendor: 'fortigate', matched: true }
              : currentTaskMethod === 'source.route_lookup'
                ? { success: true, vendor: 'fortigate', winner: { interface: 'wan1' } }
                : currentTaskMethod === 'source.packet_trace'
                  ? { success: true, vendor: 'fortigate', verdict: 'ACCEPT' }
            : { success: true, source_digest: 'a'.repeat(64) }
      } else if (method === 'system.capabilities') {
        result = { live_device_access: false, max_upload_mb: 500, tsf_max_zip_mb: 500 }
      }
      return { version: 1, id: 1, ok: true, result }
    },
    async backend_ready() {
      return { protocol_version: 1, features: supportTaskRun ? ['desktop.task_run.v1'] : [] }
    },
  } } }
  try {
    assert.equal(await activateDesktopIpcTransportFromNative(), false)
    assert.equal(isDesktopIpcTransportActive(), false)
    supportTaskRun = true
    assert.equal(await activateDesktopIpcTransportFromNative(), true)
    const typed = await ipcTransport.request({ path: '/api/capabilities' })
    assert.equal(typed instanceof Response, false)
    assert.deepEqual(typed.data, { live_device_access: false, max_upload_mb: 500, tsf_max_zip_mb: 500 })
    const updateCheck = await ipcTransport.request({ path: '/api/update/check' })
    assert.deepEqual(updateCheck.data, { available: false })
    assert.deepEqual(calls.findLast(({ method, params }) => method === 'task.run' && params.method === 'update.check').params.params, {})
    failUpdateCheck = true
    const failedUpdateCheck = await ipcTransport.request({ path: '/api/update/check' })
    assert.equal(failedUpdateCheck.status, 503)
    assert.equal(failedUpdateCheck.data.error_code, 'update_failed')
    failUpdateCheck = false
    const selected = await openFileWithDesktopApi()
    const form = new FormData()
    form.append('file', selected)
    form.append('source_vendor', 'auto')
    form.append('defer_details', 'true')
    const response = await (await import('../src/api/client.ts')).postForm('/api/preview', form)
    assert.equal(response.success, true)
    const previewTask = calls.find(({ method, params }) => method === 'task.run' && params.method === 'source.preview')
    assert.equal(previewTask.params.params.file_token, 'opaque-file-token')
    assert.equal(previewTask.params.params.vendor, 'fortigate')

    const expiredSection = await ipcTransport.request({ path: '/api/preview/section', init: {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source_vendor: 'fortigate', source_digest: 'a'.repeat(64), section: 'policies' }),
    } })
    assert.equal(expiredSection.status, 410)
    assert.equal(expiredSection.data.error_code, 'source_expired')
    assert.equal(calls.some(({ method, params }) => method === 'source.preview_section'), false,
      'preview sections must use async task RPC')
    assert.equal(calls.some(({ method, params }) => method === 'task.run' && params.method === 'source.preview_section'), true)

    for (const [path, method, extra] of [
      ['/api/source/policy-lookup', 'source.policy_lookup', { src_addr: '10.10.0.10', dst_addr: '8.8.8.8' }],
      ['/api/source/route-lookup', 'source.route_lookup', { dest_ip: '8.8.8.8' }],
      ['/api/source/packet-trace', 'source.packet_trace', { src_ip: '10.10.0.10', dst_ip: '8.8.8.8' }],
    ]) {
      const result = await postJson(path, { source_vendor: 'fortigate', source_digest: 'a'.repeat(64), ...extra })
      assert.equal(result.success, true)
      assert.equal(calls.findLast(({ method: rpc }) => rpc === 'task.run').params.method, method)
    }

    const migrationSource = { source_name: 'device.conf', source_text: '', source_digest: 'b'.repeat(64) }
    const prepared = await postJson('/api/migration/fortigate_to_palo_alto/design/prepare', {
      source: migrationSource, options: {},
    })
    assert.equal(prepared.success, true)
    const prepareCall = calls.findLast(({ method, params }) => method === 'task.run' && params.method === 'migration.prepare')
    assert.equal(prepareCall.params.params.pair_id, 'fortigate_to_palo_alto')
    assert.equal(prepareCall.params.params.source_digest, 'b'.repeat(64))
    assert.equal('source' in prepareCall.params.params, false, 'cached source text should stay out of the pipe')

    const migrationBlob = await postBlob('/api/migration/fortigate_to_palo_alto/bundle', {
      source: migrationSource, artifact: { artifact_token: 'approved-artifact-token' },
    })
    assert.equal(migrationBlob.size, 0)
    const exportedCall = calls.findLast(({ method, params }) => method === 'task.run' && params.method === 'migration.export')
    assert.equal(exportedCall.params.params.artifact_token, 'approved-artifact-token')
    const nativeSave = await saveBlobWithFallback(migrationBlob, 'migration.zip')
    assert.equal(nativeSave.status, 'saved')
    assert.deepEqual(saves.at(-1), { artifactToken: 'migration-export-token', filename: 'migration.zip' })

    const source = { source_name: 'device.conf', source_text: 'not sent with the cached digest' }
    rememberSourceDigest(source, 'a'.repeat(64))
    const policies = await fetchPreviewSection('fortigate', source, 'policies')
    assert.deepEqual(policies.rows, [{ policy_id: 7, name: 'restored-policy' }])
    const restoreCall = calls.find(({ method, params }) => method === 'task.run' && params.method === 'source.restore')
    assert.deepEqual(restoreCall.params.params, {
      vendor: 'fortigate',
      source: { vendor: 'fortigate', source_text: 'not sent with the cached digest', source_name: 'device.conf', source_digest: 'a'.repeat(64) },
    })
    const policyStartsBeforeExpiry = calls.filter(({ method, params }) => method === 'task.run' && params.method === 'source.policy_lookup').length
    expirePolicyLookup = true
    await assert.rejects(runPolicyLookup('fortigate', source, { src_addr: '10.0.0.1', dst_addr: '8.8.8.8' }), /Source analysis expired/)
    expirePolicyLookup = false
    assert.equal(calls.filter(({ method, params }) => method === 'task.run' && params.method === 'source.policy_lookup').length,
      policyStartsBeforeExpiry + 1, 'desktop IPC should surface an expired cache instead of retrying with copied source text')
    const saved = await saveSourceWorkbookOverDesktopIpc('fortigate', source, 'fast', 'device-fortigate-report.xlsx')
    assert.deepEqual(saved, { status: 'saved', filename: 'device-fortigate-report.xlsx', path: 'C:\\exports\\device-fortigate-report.xlsx' })
    const exportTask = calls.find(({ method, params }) => method === 'task.run' && params.method === 'source.export_excel')
    assert.deepEqual(exportTask.params.params, { vendor: 'fortigate', source_digest: 'a'.repeat(64), profile: 'fast' })
    assert.deepEqual(saves, [
      { artifactToken: 'migration-export-token', filename: 'migration.zip' },
      { artifactToken: 'opaque-artifact-token', filename: 'device-fortigate-report.xlsx' },
    ])
  } finally {
    resetApiTransport()
    delete globalThis.window
  }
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


test('compact plan client derives aliases from one signed artifact and preserves downloads', async (context) => {
  const { readFile } = await import('node:fs/promises')
  const ts = await import('typescript')
  const source = await readFile(new URL('../src/features/migration/migrationApi.ts', import.meta.url), 'utf8')
  const clientUrl = new URL('../src/api/client.ts', import.meta.url).href
  const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
    .replace('../../api/client', clientUrl)
  const { buildPlan, downloadCommands } = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString('base64')}`)
  const artifact = { commands: ['set address test ip-netmask 192.0.2.1/32'], command_count: 1,
    command_sha256: 'digest', signature: 'signed', decision_document: { decisions: [] },
    report: { items: [], review: { recommendations: [{ code: 'review' }], support_guidance: [] } } }
  context.mock.method(globalThis, 'fetch', async (url, init) => {
    assert.equal(url, '/api/migrate')
    assert.equal(JSON.parse(init.body).compact_response, true)
    return { ok: true, status: 200, json: async () => ({ artifact, artifact_id: 'id', plan_status: 'READY',
      command_count: 1, counts: {}, render_summary: {}, blocking_reasons: [] }) }
  })
  const result = await buildPlan({ vendor: 'fortigate', source_text: 'source' }, { decisions: [] })
  assert.equal(result.commands, artifact.commands)
  assert.equal(result.report, artifact.report)
  assert.equal(result.decision_document, artifact.decision_document)
  assert.equal(result.recommendations, artifact.report.review.recommendations)
  assert.equal(result.support_guidance, artifact.report.review.support_guidance)
  assert.equal(await (await downloadCommands(result)).text(), artifact.commands.join('\n'))
})
