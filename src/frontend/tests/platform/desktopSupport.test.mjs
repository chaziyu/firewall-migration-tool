import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import ts from 'typescript'

import path from 'node:path'

function loadDesktopUtils() {
  const rootDir = path.resolve(new URL('../../src', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'))
  const cache = new Map()
  const load = (absPath) => {
    const norm = path.normalize(absPath)
    if (cache.has(norm)) return cache.get(norm).exports
    const compiled = ts.transpileModule(readFileSync(norm, 'utf8'), {
      compilerOptions: { module: ts.ModuleKind.CommonJS },
    }).outputText
    const mod = { exports: {} }
    cache.set(norm, mod)
    const req = (spec) => {
      const base = path.resolve(path.dirname(norm), spec)
      const target = [base, `${base}.ts`, `${base}.tsx`].find((p) => {
        try { readFileSync(p, 'utf8'); return true } catch { return false }
      })
      if (!target) throw new Error(`Cannot resolve ${spec} from ${norm}`)
      return load(target)
    }
    new Function('require', 'exports', 'module', compiled)(req, mod.exports, mod)
    return mod.exports
  }
  return load(path.join(rootDir, 'utils/desktop.ts'))
}

test('saveBlobWithFallback uses pywebview.api.save_file when available', async () => {
  const { saveBlobWithFallback } = loadDesktopUtils()
  const originalWindow = globalThis.window
  const calls = []
  globalThis.window = {
    pywebview: {
      api: {
        async save_file(filename, contentBase64) {
          calls.push({ filename, contentBase64 })
          return { saved: true, cancelled: false, filename }
        },
      },
    },
  }
  try {
    const blob = new Blob(['hello-xlsx'], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' })
    const result = await saveBlobWithFallback(blob, 'fortigate-source-report.xlsx')
    assert.deepEqual(result, { status: 'saved', filename: 'fortigate-source-report.xlsx' })
    assert.equal(calls.length, 1)
    assert.equal(calls[0].filename, 'fortigate-source-report.xlsx')
    assert.equal(Buffer.from(calls[0].contentBase64, 'base64').toString('utf8'), 'hello-xlsx')
  } finally {
    globalThis.window = originalWindow
  }
})

test('saveBlobWithFallback stages a binary desktop transfer without Base64', async () => {
  const { saveBlobWithFallback } = loadDesktopUtils()
  const originalWindow = globalThis.window
  const OriginalXhr = globalThis.XMLHttpRequest
  const calls = []
  class FakeXhr {
    open(method, url) { this.method = method; this.url = url }
    setRequestHeader(name, value) { this.header = [name, value] }
    send(body) {
      this.body = body
      queueMicrotask(() => {
        this.status = 201
        this.response = { token: 'one-time-transfer-token', size: body.size }
        this.onload()
      })
    }
  }
  globalThis.XMLHttpRequest = FakeXhr
  globalThis.window = {
    pywebview: {
      api: {
        async save_file() { throw new Error('Base64 save must not be called') },
        async save_transfer(token, filename) {
          calls.push({ token, filename })
          return { saved: true, cancelled: false, filename, path: 'C:\\Exports\\large.xlsx' }
        },
      },
    },
  }
  try {
    const blob = new Blob([new Uint8Array(1024 * 1024)], { type: 'application/octet-stream' })
    const result = await saveBlobWithFallback(blob, 'large.xlsx')
    assert.deepEqual(result, { status: 'saved', filename: 'large.xlsx', path: 'C:\\Exports\\large.xlsx' })
    assert.deepEqual(calls, [{ token: 'one-time-transfer-token', filename: 'large.xlsx' }])
  } finally {
    globalThis.window = originalWindow
    globalThis.XMLHttpRequest = OriginalXhr
  }
})

test('saveBlobWithFallback returns cancelled when desktop save dialog is cancelled', async () => {
  const { saveBlobWithFallback } = loadDesktopUtils()
  const originalWindow = globalThis.window
  globalThis.window = {
    pywebview: {
      api: {
        async save_file() {
          return { saved: false, cancelled: true }
        },
      },
    },
  }
  try {
    const blob = new Blob(['xlsx'])
    const result = await saveBlobWithFallback(blob, 'fortigate-source-report.xlsx')
    assert.deepEqual(result, { status: 'cancelled', filename: 'fortigate-source-report.xlsx' })
  } finally {
    globalThis.window = originalWindow
  }
})

test('saveBlobWithFallback prefers pywebview.api.save_file for native Save dialog', async () => {
  const { saveBlobWithFallback } = loadDesktopUtils()
  const originalWindow = globalThis.window
  const saveCalls = []
  let downloadFileCalled = false
  globalThis.window = {
    pywebview: {
      api: {
        async download_file() {
          downloadFileCalled = true
          return { saved: true, cancelled: false }
        },
        async save_file(filename, contentBase64) {
          saveCalls.push({ filename, contentBase64 })
          return { saved: true, cancelled: false, filename: 'edge-fortigate-report-1.xlsx', path: 'C:\\Users\\demo\\Documents\\edge-fortigate-report-1.xlsx' }
        },
      },
    },
  }
  try {
    const blob = new Blob(['xlsx-bytes'])
    const result = await saveBlobWithFallback(blob, 'edge-fortigate-report.xlsx')
    assert.equal(downloadFileCalled, false)
    assert.equal(saveCalls.length, 1)
    assert.deepEqual(result, {
      status: 'saved',
      filename: 'edge-fortigate-report-1.xlsx',
      path: 'C:\\Users\\demo\\Documents\\edge-fortigate-report-1.xlsx',
    })
  } finally {
    globalThis.window = originalWindow
  }
})

test('saveBlobWithFallback falls back to pywebview.api.download_file when save_file is absent', async () => {
  const { saveBlobWithFallback } = loadDesktopUtils()
  const originalWindow = globalThis.window
  const downloadCalls = []
  globalThis.window = {
    pywebview: {
      api: {
        async download_file(filename, contentBase64) {
          downloadCalls.push({ filename, contentBase64 })
          return { saved: true, cancelled: false, filename, path: 'C:\\Users\\demo\\Downloads\\edge-fortigate-report.xlsx' }
        },
      },
    },
  }
  try {
    const blob = new Blob(['xlsx-bytes'])
    const result = await saveBlobWithFallback(blob, 'edge-fortigate-report.xlsx')
    assert.equal(downloadCalls.length, 1)
    assert.deepEqual(result, {
      status: 'saved',
      filename: 'edge-fortigate-report.xlsx',
      path: 'C:\\Users\\demo\\Downloads\\edge-fortigate-report.xlsx',
    })
  } finally {
    globalThis.window = originalWindow
  }
})

test('openFileWithDesktopApi decodes selected file into a File instance', async () => {
  const { openFileWithDesktopApi } = loadDesktopUtils()
  const originalWindow = globalThis.window
  const openCalls = []
  globalThis.window = {
    pywebview: {
      api: {
        async open_file(accept) {
          openCalls.push(accept)
          return {
            selected: true,
            cancelled: false,
            filename: 'edge.conf',
            content_base64: Buffer.from('config system global\n', 'utf8').toString('base64'),
          }
        },
      },
    },
  }
  try {
    const file = await openFileWithDesktopApi('.conf,.cfg')
    assert.deepEqual(openCalls, ['.conf,.cfg'])
    assert.ok(file instanceof File)
    assert.equal(file.name, 'edge.conf')
    assert.equal(await file.text(), 'config system global\n')
  } finally {
    globalThis.window = originalWindow
  }
})

test('openFileWithDesktopApi returns null when cancelled and throws on error', async () => {
  const { openFileWithDesktopApi } = loadDesktopUtils()
  const originalWindow = globalThis.window
  globalThis.window = {
    pywebview: {
      api: {
        async open_file() {
          return { selected: false, cancelled: true }
        },
      },
    },
  }
  try {
    assert.equal(await openFileWithDesktopApi('.xml'), null)
    globalThis.window.pywebview.api.open_file = async () => ({
      selected: false,
      cancelled: false,
      error: 'Permission denied',
    })
    await assert.rejects(() => openFileWithDesktopApi('.xml'), /Permission denied/)
  } finally {
    globalThis.window = originalWindow
  }
})

test('openFileWithDesktopApi fetches streamed download_url for large desktop files', async () => {
  const { openFileWithDesktopApi } = loadDesktopUtils()
  const originalWindow = globalThis.window
  const originalFetch = globalThis.fetch
  const fetchCalls = []
  globalThis.window = {
    pywebview: {
      api: {
        async open_file() {
          return {
            selected: true,
            cancelled: false,
            filename: 'large-tsf.zip',
            download_url: '/_desktop_open/tok123',
          }
        },
      },
    },
  }
  globalThis.fetch = async (url, init) => {
    fetchCalls.push({ url, init })
    return new Response(new Uint8Array([80, 75, 3, 4]), { status: 200 })
  }
  try {
    const file = await openFileWithDesktopApi('.zip')
    assert.ok(file instanceof File)
    assert.equal(file.name, 'large-tsf.zip')
    assert.deepEqual(Array.from(new Uint8Array(await file.arrayBuffer())), [80, 75, 3, 4])
    assert.deepEqual(fetchCalls, [{ url: '/_desktop_open/tok123', init: { credentials: 'same-origin' } }])

    globalThis.fetch = async () => new Response('missing', { status: 404 })
    await assert.rejects(() => openFileWithDesktopApi('.zip'), /Could not read selected file/)
  } finally {
    globalThis.window = originalWindow
    globalThis.fetch = originalFetch
  }
})

test('native render acknowledgement waits for a painted frame and remains optional', () => {
  const appSource = readFileSync(new URL('../../src/App.tsx', import.meta.url), 'utf8')
  const desktopSource = readFileSync(new URL('../../src/platform/desktop/contracts.ts', import.meta.url), 'utf8')
  assert.match(desktopSource, /app_rendered\?: \(\) => Promise<boolean>/)
  assert.match(appSource, /useEffect\(\(\) => \{/)
  assert.match(appSource, /requestAnimationFrame\(\(\) => \{/)
  assert.match(appSource, /readyApi\.app_rendered\(\)/)
  assert.match(appSource, /markStartupMilestone\('first_paint'\)/)
  assert.match(appSource, /pywebviewready/)
})

test('authenticated backend readiness is reported even when startup tracing is disabled', async () => {
  const { notifyDesktopBackendReady } = loadDesktopUtils()
  const originalWindow = globalThis.window
  const calls = []
  globalThis.window = {
    pywebview: {
      api: {
        startup_trace_enabled: false,
        backend_api_ready: async () => {
          calls.push('ready')
          return true
        },
      },
    },
  }
  try {
    notifyDesktopBackendReady()
    await Promise.resolve()
    assert.deepEqual(calls, ['ready'])
  } finally {
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
  }
})

test('direct download bypasses Blob and staging and deletes a cancelled token', async (context) => {
  const { postBlob } = await import('../../src/api/client.ts')
  const { saveBlobWithFallback } = loadDesktopUtils()
  const originalWindow = globalThis.window
  const meta = { token: 'a'.repeat(43), size: 50, filename: 'test.xlsx', mimetype: 'application/octet-stream' }
  const deleted = []
  let cancelled = false
  globalThis.window = { pywebview: { api: {
    async save_transfer(token, filename) {
      assert.equal(token, meta.token)
      assert.equal(filename, 'chosen.xlsx')
      return { saved: !cancelled, cancelled }
    },
  } } }
  context.mock.method(globalThis, 'fetch', async (url, init) => {
    if (init.method === 'DELETE') {
      deleted.push(url)
      return new Response(null, { status: 204 })
    }
    assert.equal(init.headers['X-Desktop-Transfer'], '1')
    const response = Response.json(meta, { headers: { 'X-Desktop-Transfer': '1' } })
    response.blob = () => assert.fail('renderer must not allocate a Blob')
    return response
  })
  try {
    const download = () => postBlob('/api/extract/excel', {}, { contentTypes: [meta.mimetype] })
    assert.equal((await saveBlobWithFallback(await download(), 'chosen.xlsx')).status, 'saved')
    assert.deepEqual(deleted, [])
    cancelled = true
    assert.equal((await saveBlobWithFallback(await download(), 'chosen.xlsx')).status, 'cancelled')
    assert.deepEqual(deleted, ['/_desktop_transfer/' + meta.token])
    meta.size = -1
    await assert.rejects(download(), /Invalid desktop export metadata/)
    assert.equal(deleted.length, 2)
  } finally {
    globalThis.window = originalWindow
  }
})
