// Exercise the built application and real local API with synthetic archives only.
// Focused on cross-session isolation (403), real comparison diff, secret sanitization,
// export binary signatures, and server-side session cleanup.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readdir, rm } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath, pathToFileURL } from 'node:url'

const repo = fileURLToPath(new URL('../../../..', import.meta.url))
const modulePath = process.env.TSF_PLAYWRIGHT_MODULE
const { chromium } = await import(modulePath ? pathToFileURL(modulePath).href : 'playwright-core')
const root = await mkdtemp(path.join(os.tmpdir(), 'fwmigrate-tsf-live-'))
const python = process.env.TSF_PYTHON || path.join(repo, '.venv/Scripts/python.exe')
const server = spawn(python, [path.join(repo, 'tests/tsf/serve_synthetic_tsf.py'), '--root', root], {
  cwd: repo, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
  env: { ...process.env, PYTHONPATH: [repo, path.join(repo, 'src'), process.env.PYTHONPATH].filter(Boolean).join(path.delimiter) },
})
let errors = '', browser
server.stderr.on('data', chunk => { errors += chunk })
const exit = once(server, 'exit')

try {
  const lines = createInterface({ input: server.stdout })
  const port = await Promise.race([
    once(lines, 'line').then(([line]) => Number(line)),
    exit.then(([code]) => { throw new Error('Synthetic server exited: ' + code + ' ' + errors) }),
    new Promise((_, reject) => setTimeout(() => reject(new Error('Synthetic server startup timed out: ' + errors)), 45000).unref()),
  ])
  lines.close()
  assert.ok(Number.isInteger(port) && port > 0)
  const base = 'http://127.0.0.1:' + port
  browser = await chromium.launch({ executablePath: process.env.TSF_EDGE_PATH, headless: true })
  const context = await browser.newContext({ acceptDownloads: true })
  const page = await context.newPage()
  const ids = []
  const pageErrors = []
  page.on('pageerror', error => pageErrors.push(error.message))
  page.on('response', async response => {
    if (!response.url().includes('/api/tsf/progress/') || !response.ok()) return
    const data = await response.json().catch(() => null)
    if (data?.status === 'done' && !ids.includes(data.session_id)) ids.push(data.session_id)
  })
  page.setDefaultTimeout(15000)

  await page.goto(base)
  await page.getByText('PA TSF', { exact: true }).click()
  await page.getByLabel('Drop PAN-OS technical support archive here').setInputFiles(path.join(root, 'synthetic-tsf.zip'))
  await page.getByRole('tab', { name: 'Running Configuration' }).click()
  await page.getByLabel('Baseline configuration').selectOption('running-config.xml')
  assert.equal(ids.length, 1)

  // Security boundary: another browser context must not access this session.
  const stranger = await browser.newContext()
  const denied = await stranger.request.get(base + '/api/tsf/configuration?session_id=' + ids[0])
  assert.equal(denied.status(), 403)
  await stranger.close()

  // Real comparison diff and automatic cleanup of the comparison session on close.
  await page.getByLabel('Authorized comparison archive').setInputFiles(path.join(root, 'synthetic-comparison.zip'))
  await page.getByLabel('Comparison configuration').selectOption('running-config.xml')
  await page.getByRole('button', { name: 'Compare configurations' }).click()
  await page.getByText('Address: server').waitFor()
  await page.getByRole('button', { name: 'Close comparison archive' }).click()
  assert.equal(ids.length, 2)
  const missing = await context.request.get(base + '/api/tsf/configuration?session_id=' + ids[1])
  assert.equal(missing.status(), 404)

  // Verify secret sanitization and export binary signatures via API without redundant UI clicks.
  const exportRes = await context.request.post(base + '/api/tsf/tac/export', {
    data: { session_id: ids[0], format: 'text', description: 'Synthetic incident', evidence: [] },
  })
  assert.equal(exportRes.status(), 200)
  const textBytes = Buffer.from(await exportRes.body())
  assert.ok(textBytes.includes(Buffer.from('Synthetic incident')))
  assert.ok(!textBytes.includes(Buffer.from('synthetic-password')))
  for (const [format, signature] of [['excel', 'PK'], ['word', 'PK'], ['pdf', '%PDF']]) {
    const res = await context.request.post(base + '/api/tsf/tac/export', {
      data: { session_id: ids[0], format, description: 'Synthetic incident', evidence: [] },
    })
    assert.equal(res.status(), 200, format)
    assert.ok(Buffer.from(await res.body()).includes(Buffer.from(signature)), format)
  }

  const cleanup = await context.request.delete(base + '/api/tsf/session/' + ids[0])
  assert.equal(cleanup.status(), 200)
  assert.deepEqual(await readdir(path.join(root, 'sessions')), [])
  assert.deepEqual(pageErrors, [])
  console.log('Edge real API, isolation, comparison, export and session cleanup passed')
} finally {
  if (browser) await browser.close()
  server.stdin.end('\n')
  await Promise.race([exit, new Promise(resolve => setTimeout(resolve, 10000).unref())])
  if (server.exitCode === null) server.kill()
  const resolved = path.resolve(root)
  assert.equal(path.dirname(resolved), path.resolve(os.tmpdir()))
  assert.ok(path.basename(resolved).startsWith('fwmigrate-tsf-live-'))
  await rm(resolved, { recursive: true, force: true, maxRetries: 20, retryDelay: 300 })
}
