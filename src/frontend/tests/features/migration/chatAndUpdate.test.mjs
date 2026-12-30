import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import { createSharedVite } from '../../support/testHelpers.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(here, '../../../../../')
const frontendRoot = path.resolve(here, '../../..')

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

test('static web CSP allows Google Generative Language API in connect-src', async () => {
  const raw = await readFile(path.join(repoRoot, 'browser-runtime/security-policy.json'), 'utf8')
  const policy = JSON.parse(raw).contentSecurityPolicy
  const connectSrc = policy.split(';').map((part) => part.trim()).find((part) => part.startsWith('connect-src '))
  assert.ok(connectSrc, 'Expected connect-src directive in security-policy.json')
  assert.ok(
    connectSrc.split(/\s+/).includes('https://generativelanguage.googleapis.com'),
    `Expected connect-src to allow https://generativelanguage.googleapis.com, got: ${connectSrc}`,
  )
})

test('static web Gemini verification stores key only after success and surfaces failure', async () => {
  const origFetch = globalThis.fetch
  const staticVite = await createServer({
    root: frontendRoot,
    logLevel: 'silent',
    server: { middlewareMode: true },
    appType: 'custom',
    define: {
      'import.meta.env.VITE_BROWSER_RUNTIME': JSON.stringify('1'),
    },
  })
  try {
    const { saveGoogleApiKey, removeGoogleApiKey, loadChatState } = await staticVite.ssrLoadModule('/src/features/chat/chatApi.ts')

    await removeGoogleApiKey()
    let fail = true
    globalThis.fetch = async (url, init = {}) => {
      assert.match(String(url), /^https:\/\/generativelanguage\.googleapis\.com\/v1beta\/models/)
      assert.equal(init.method, 'GET')
      if (fail) {
        return { ok: false, status: 401, json: async () => ({}) }
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          models: [
            { name: 'models/gemini-flash-lite-latest', displayName: 'Gemini Flash-Lite Latest', supportedGenerationMethods: ['generateContent'] },
            { name: 'models/gemini-4-hydrogen', displayName: 'Gemini 4 Hydrogen', supportedGenerationMethods: ['generateContent'] },
            { name: 'models/unlisted-model', displayName: 'Unlisted', supportedGenerationMethods: ['generateContent'] },
          ],
        }),
      }
    }

    await assert.rejects(
      () => saveGoogleApiKey('AIzaSyFakeKeyForUnitTest123456'),
      /Authentication failed \(HTTP 401\)/,
    )
    const afterFailure = await loadChatState('/api/chat?scope=workspace&workspace_mode=general&revision=1')
    assert.equal(afterFailure.configured, false)

    fail = false
    const afterSuccess = await saveGoogleApiKey('AIzaSyFakeKeyForUnitTest123456')
    assert.equal(afterSuccess.configured, true)
    assert.equal(afterSuccess.can_remember, false)
    assert.deepEqual(
      afterSuccess.models.map((m) => m.id),
      ['gemini-flash-lite-latest', 'gemini-4-hydrogen'],
    )

    await removeGoogleApiKey()
  } finally {
    globalThis.fetch = origFetch
    await staticVite.close()
  }
})
