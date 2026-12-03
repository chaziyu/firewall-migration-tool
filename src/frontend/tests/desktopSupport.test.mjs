import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import ts from 'typescript'

function loadDesktopUtils() {
  const compiled = ts.transpileModule(readFileSync(new URL('../src/utils/desktop.ts', import.meta.url), 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.CommonJS },
  }).outputText
  const exports = {}
  new Function('exports', compiled)(exports)
  return exports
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

test('saveBlobWithFallback prefers pywebview.api.download_file for native Downloads without dialog', async () => {
  const { saveBlobWithFallback } = loadDesktopUtils()
  const originalWindow = globalThis.window
  const downloadCalls = []
  let saveFileCalled = false
  globalThis.window = {
    pywebview: {
      api: {
        async download_file(filename, contentBase64) {
          downloadCalls.push({ filename, contentBase64 })
          return { saved: true, cancelled: false, filename: 'edge-fortigate-report-1.xlsx', path: 'C:\\Users\\demo\\Downloads\\edge-fortigate-report-1.xlsx' }
        },
        async save_file() {
          saveFileCalled = true
          return { saved: true, cancelled: false }
        },
      },
    },
  }
  try {
    const blob = new Blob(['xlsx-bytes'])
    const result = await saveBlobWithFallback(blob, 'edge-fortigate-report.xlsx')
    assert.equal(saveFileCalled, false)
    assert.equal(downloadCalls.length, 1)
    assert.deepEqual(result, {
      status: 'saved',
      filename: 'edge-fortigate-report-1.xlsx',
      path: 'C:\\Users\\demo\\Downloads\\edge-fortigate-report-1.xlsx',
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
