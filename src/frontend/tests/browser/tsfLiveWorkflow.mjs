// Exercise the built application and real local API with synthetic archives only.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises'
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
  await page.getByRole('tab', { name: 'Health Check' }).click()
  await page.getByRole('button', { name: 'Investigate', exact: true }).click()
  await page.getByLabel('Destination address').fill('192.0.2.8')
  await page.getByRole('button', { name: 'Scan captures' }).click()
  await page.getByRole('region', { name: 'Network investigation' }).getByText('192.0.2.0/24').waitFor()
  await page.getByRole('tab', { name: 'Running Configuration' }).click()
  await page.getByLabel('Baseline configuration').selectOption('running-config.xml')
  assert.equal(ids.length, 1)
  const stranger = await browser.newContext()
  const denied = await stranger.request.get(base + '/api/tsf/configuration?session_id=' + ids[0])
  assert.equal(denied.status(), 403)
  await stranger.close()
  await page.getByLabel('Authorized comparison archive').setInputFiles(path.join(root, 'synthetic-comparison.zip'))
  await page.getByLabel('Comparison configuration').selectOption('running-config.xml')
  await page.getByRole('button', { name: 'Compare configurations' }).click()
  await page.getByText(/Same device verified by archived serial evidence/).waitFor()
  await page.getByText('Address: server').waitFor()
  await page.getByRole('button', { name: 'Close comparison archive' }).click()
  await page.getByRole('button', { name: 'Open in Read Config' }).click()
  await page.locator('section.source-report').waitFor()
  await page.getByRole('button', { name: 'Return to TSF Explorer' }).click()
  await page.getByRole('tab', { name: 'Evidence & TAC Bundle' }).click()
  await page.getByLabel('Keywords (comma separated)').fill('connection timed out')
  await page.getByRole('button', { name: 'Search events' }).click()
  await page.getByRole('button', { name: /View event details/ }).click()
  await page.getByRole('button', { name: 'Add to evidence' }).click()
  await page.getByRole('tab', { name: /TAC Evidence Bundle/ }).click()
  await page.getByLabel('Incident summary (your assessment)').fill('Synthetic incident')
  for (const [name, signature] of [
    ['Download evidence text', 'Synthetic incident'], ['Download Excel report', 'PK'],
    ['Download Word report', 'PK'], ['Download PDF report', '%PDF'],
  ]) {
    const pending = page.waitForEvent('download')
    await page.getByRole('button', { name, exact: true }).click()
    const download = await pending
    const bytes = await readFile(await download.path())
    assert.ok(bytes.includes(Buffer.from(signature)), name)
    if (name === 'Download evidence text') assert.ok(!bytes.includes(Buffer.from('synthetic-password')))
  }
  assert.equal(ids.length, 2)
  const missing = await context.request.get(base + '/api/tsf/configuration?session_id=' + ids[1])
  assert.equal(missing.status(), 404)
  const cleanup = await context.request.delete(base + '/api/tsf/session/' + ids[0])
  assert.equal(cleanup.status(), 200)
  assert.deepEqual(await readdir(path.join(root, 'sessions')), [])
  assert.deepEqual(pageErrors, [])
  console.log('Edge real API, comparison, export and session cleanup passed')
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
