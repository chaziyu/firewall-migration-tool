import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('apiFetch retries 429 and sourceApi sends source_digest with 410 fallback', async () => {
  const { apiFetch } = await vite.load('/src/api/client.ts')
  const { previewSource, fetchSecurityAudit } = await vite.load('/src/features/source/sourceApi.ts')

  const origFetch = globalThis.fetch
  const calls = []
  let auditAttempt = 0
  let retryAttempt = 0
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || 'GET', body: init.body, signal: init.signal })
    if (url === '/api/retry-test') {
      retryAttempt += 1
      if (retryAttempt === 1) {
        return { status: 429, ok: false, headers: { get: () => '0' }, body: { cancel: async () => {} } }
      }
      return { status: 200, ok: true, json: async () => ({ ok: true }) }
    }
    if (url === '/api/preview') {
      return {
        status: 200,
        ok: true,
        json: async () => ({
          vendor: 'fortigate',
          source_digest: 'a'.repeat(64),
          source_evidence: { vendor: 'fortigate', source_text: 'config system global\nend', source_name: 'fw.conf' },
        }),
      }
    }
    if (url === '/api/source/audit') {
      auditAttempt += 1
      if (auditAttempt === 1) {
        return {
          status: 410,
          ok: false,
          json: async () => ({ success: false, error_code: 'source_expired', error: 'expired' }),
        }
      }
      return {
        status: 200,
        ok: true,
        json: async () => ({ success: true, certificates: [], exposure: [], posture: [], hygiene: {}, quick_audit: {} }),
      }
    }
    throw new Error(`Unexpected URL: ${url}`)
  }
  try {
    const retryResp = await apiFetch('/api/retry-test', { method: 'POST' })
    assert.equal(retryResp.status, 200)
    assert.equal(retryAttempt, 2)

    const fakeFile = new File(['config system global\nend'], 'fw.conf', { type: 'text/plain' })
    const pv = await previewSource(fakeFile, 'fortigate')
    const controller = new AbortController()
    const audit = await fetchSecurityAudit('fortigate', pv.source_evidence, { signal: controller.signal })
    assert.equal(audit.success, true)
    const auditCalls = calls.filter((c) => c.url === '/api/source/audit').map((c) => JSON.parse(c.body))
    assert.equal(auditCalls.length, 2)
    assert.equal(auditCalls[0].source_digest, 'a'.repeat(64))
    assert.equal(auditCalls[0].source, undefined)
    assert.ok(auditCalls[1].source && auditCalls[1].source.source_text)
    assert.ok(calls.filter((c) => c.url === '/api/source/audit').every((c) => c.signal === controller.signal))
  } finally {
    globalThis.fetch = origFetch
  }
})
