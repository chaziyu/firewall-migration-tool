// Run with TSF_PLAYWRIGHT_MODULE pointing to an installed playwright-core package.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createServer } from 'vite'
import react from '@vitejs/plugin-react'

const modulePath = process.env.TSF_PLAYWRIGHT_MODULE
const { chromium } = await import(modulePath ? pathToFileURL(modulePath).href : 'playwright-core')
const root = fileURLToPath(new URL('../..', import.meta.url))
const server = await createServer({
  root, configFile: false, server: { host: '127.0.0.1', port: 0 },
  plugins: [react(), {
    name: 'synthetic-tsf-workflow',
    configureServer(vite) {
      vite.middlewares.use('/tsf-workflow', async (_req, res) => {
        res.setHeader('Content-Type', 'text/html')
        res.end(await vite.transformIndexHtml('/tsf-workflow', '<div id="root"></div><script type="module" src="/tests/browser/tsfWorkflowFixture.tsx"></script>'))
      })
    },
  }],
})
await server.listen()
const webview = process.env.TSF_WEBVIEW2_HOST === '1'
const repo = fileURLToPath(new URL('../../../..', import.meta.url))
let browser, host, hostExit, monitor, monitorExit, temporary, hostErrors = '', monitorOutput = ''

async function availablePort() {
  const socket = net.createServer()
  socket.listen(0, '127.0.0.1')
  await once(socket, 'listening')
  const port = socket.address().port
  await new Promise(resolve => socket.close(resolve))
  return port
}

try {
  if (webview) {
    temporary = await mkdtemp(path.join(os.tmpdir(), 'fwmigrate-tsf-webview2-'))
    const profile = path.join(temporary, 'profile')
    const port = await availablePort()
    host = spawn('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
      path.join(repo, 'tests/desktop/tsf_webview2_host.ps1'), '-Sdk', path.join(repo, '.tools/webview2'),
      '-Profile', profile, '-Port', String(port), '-StopFile', path.join(temporary, 'stop')],
    { windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] })
    host.stderr.on('data', chunk => { hostErrors += chunk })
    hostExit = once(host, 'exit')
    monitor = spawn(process.env.TSF_PYTHON || path.join(repo, '.venv/Scripts/python.exe'),
      [path.join(repo, 'tests/desktop/tsf_webview2_monitor.py'), String(host.pid), profile],
      { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
    monitor.stdout.on('data', chunk => { monitorOutput += chunk })
    monitor.stderr.on('data', chunk => { hostErrors += chunk })
    monitorExit = once(monitor, 'exit')
    const deadline = Date.now() + 45000
    while (Date.now() < deadline) {
      if (host.exitCode !== null) throw new Error('WebView2 host exited: ' + hostErrors)
      try {
        const response = await fetch('http://127.0.0.1:' + port + '/json/version')
        if (response.ok) break
      } catch {}
      await new Promise(resolve => setTimeout(resolve, 250))
    }
    browser = await chromium.connectOverCDP('http://127.0.0.1:' + port)
  } else {
    browser = await chromium.launch({ executablePath: process.env.TSF_EDGE_PATH, headless: true })
  }
  const page = webview ? browser.contexts()[0].pages()[0] : await browser.newPage()
  if (!page) throw new Error('WebView2 page is unavailable.')
  const errors = []
  const deletedSessions = []
  const reportRequests = []
  page.setDefaultTimeout(8000)
  page.on('pageerror', error => { errors.push(error.message); console.error(error.message) })
  page.on('console', message => { if (message.type() === 'error') console.error(message.text()) })
  page.on('response', response => {
    if (response.status() >= 400 || response.headers()['content-type']?.includes('application/json') && !response.url().includes('/api/')) {
      console.error(response.status(), response.url())
    }
  })
  await page.route(url => url.pathname.startsWith('/api/'), async route => {
    const url = new URL(route.request().url())
    const body = route.request().headers()['content-type']?.includes('application/json') ? route.request().postDataJSON() : {}
    let data = { success: true }
    if (url.pathname.endsWith('/tac/export')) {
      reportRequests.push(body)
      const types = { text: 'text/plain', excel: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        word: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', pdf: 'application/pdf' }
      await route.fulfill({ status: 200, contentType: types[body.format], body: Buffer.from('synthetic report ' + body.format) })
      return
    } else if (url.pathname.includes('/session/') && route.request().method() === 'DELETE') {
      deletedSessions.push(url.pathname.split('/').pop())
    } else if (url.pathname.endsWith('/upload')) {
      data = { success: true, job_id: 'comparison-job', filename: 'synthetic.zip' }
    } else if (url.pathname.includes('/progress/')) {
      data = { success: true, status: 'done', session_id: 'comparison', progress: 100 }
    } else if (url.pathname.endsWith('/configuration/open')) {
      data = { success: true, source_digest: 'a'.repeat(64), source_evidence: { source_name: 'running-config.xml' } }
    } else if (url.pathname.endsWith('/configuration/compare')) {
      data = { success: true, identity: 'different', identity_evidence: { baseline: [{ source: 'show_system_info.txt', line: 1 }], comparison: [] }, limited: false, result: {
        summary: { modified: 1 }, warning: 'Selected typed fields only.', coverage: ['Objects & Groups'],
        domains: [{ name: 'Objects & Groups', count: 1, rows: [{ id: 'objects:0', change: 'Modified',
          item: 'Address: server', scope: 'vsys1', details: 'Address changed', fields: [] }] }],
      } }
    } else if (url.pathname.endsWith('/configuration')) {
      data = { success: true, candidates: [{ path: 'running-config.xml', eligible: true, size: 100, reason: '' },
        { path: 'other/running-config.xml', eligible: true, size: 100, reason: '' }], excluded: ['mergesp.xml'] }
    } else if (url.pathname.endsWith('/overview')) {
      data = { success: true, catalog: [{ category: 'GlobalProtect', total: 1, omitted: 0, missing: [],
        files: [{ path: 'show_log_globalprotect.txt', name: 'show_log_globalprotect.txt', status: 'Unscanned' }] }] }
    } else if (url.pathname.endsWith('/health')) {
      data = { success: true, rows: [{ Metric: 'Hostname', Value: 'synthetic-fw', Status: 'Healthy', Source: '', Line: null }],
        scanned: 1, skipped: 0, lifecycle: null, snapshots: [{ Kind: 'Routes', Command: 'show routing route',
          Columns: ['Virtual router', 'Destination'], Captures: 1, Sources: [{ Source: 'techsupport.txt', Line: 1 }],
          Rows: [{ Source: 'techsupport.txt', Line: 4, Capture: 1, Fields: { 'Virtual router': 'blue', Destination: '192.0.2.0/24' } }],
          Omitted: 0, Unparsed: 0 }] }
    } else if (url.pathname.endsWith('/network/investigate')) {
      const row = body.kind === 'route'
        ? { Source: 'techsupport.txt', Line: 4, Capture: 1, Command: 'show routing route',
          Fields: { 'Virtual router': 'blue', Destination: '192.0.2.0/24' }, 'Prefix length': 24 }
        : { Source: 'techsupport.txt', Line: 8, Capture: 1, Command: 'show high-availability all',
          Scope: 'Local Information', Field: 'State', Value: 'active' }
      data = { success: true, kind: body.kind, rows: [row], matches: 1, omitted: 0,
        coverage: { scanned: 1, skipped: 0, bytes: 100, long_lines: 0 } }
    } else if (url.pathname.endsWith('/scenario')) {
      const fields = body.kind === 'globalprotect' ? { user: 'alice', gateway: 'gw1', status: 'failure', event: 'login' }
        : { admin: 'operator', command: 'set', result: 'success', client: 'CLI' }
      data = { success: true, observations: [{ File: 'show_log_' + body.kind + '.txt', Line: 2, EndLine: 3,
        Timestamp: '2026-12-04 12:00:00', Text: 'synthetic observation', Context: 'synthetic observation',
        'Level hint': 'unknown', 'Level source': 'unknown', fields }], uncertain: [], coverage: [], groups: [], failures: [], failure_gateways: [],
        omitted_sources: 0, note: 'Source times are provisional.' }
    } else if (url.pathname.endsWith('/timeline')) {
      data = { success: true, events: [{ File: 'show_log_system.txt', Line: 2, EndLine: 3,
        Timestamp: '2026-12-04 12:00:00', Category: 'System Resources', Clock: 'Source local',
        Text: 'synthetic event 2', Context: 'synthetic context', 'Level hint': 'high', 'Level source': 'verified' }],
        uncertain: [], event_count: 1, uncertain_count: 0, groups: [], coverage: [], catalog_omitted: 0,
        display_limited: false, clock_note: 'Source-local times are provisional.' }
    } else if (url.pathname.endsWith('/events/search')) {
      const line = body.query === 'second' ? 8 : 2
      data = { success: true, events: [{ File: 'show_log_system.txt', Line: line, EndLine: line + 1,
        Text: 'synthetic event ' + line, Context: 'synthetic context', Timestamp: '2026-12-04 12:00:00',
        'Level hint': 'high', 'Level source': 'verified' }], levels: ['high'], continuation: null,
        filters: { query: body.query, path_filter: body.path_filter, from_ts: '', to_ts: '', levels: null },
        stats: { files: 1, bytes: 100, skipped: 0, long_lines: 0, limited: false,
          stop_reason: 'complete', max_results: 1000, max_bytes: 268435456 } }
    } else if (url.pathname.endsWith('/file')) {
      data = { success: true, rel_path: 'show_log_system.txt', size_human: '100 B', total_lines: 10,
        total_pages: 1, page: 0, lines: [[2, 'synthetic event']] }
    } else if (url.pathname.endsWith('/files')) data = { success: true, files: ['show_log_system.txt'], total: 1 }
    await route.fulfill({ json: data })
  })
  await page.goto('http://127.0.0.1:' + server.httpServer.address().port + '/tsf-workflow')
  await page.getByText('synthetic-fw').waitFor()
  await page.getByRole('button', { name: 'Investigate GlobalProtect' }).click()
  await page.getByRole('button', { name: 'Scan GlobalProtect' }).click()
  await page.getByRole('button', { name: 'Details', exact: true }).click()
  await page.getByRole('button', { name: 'Review preceding changes' }).click()
  assert.equal(await page.getByLabel('Start source time').filter({ visible: true }).inputValue(), '2026-12-04T11:30')
  assert.equal(await page.getByLabel('End source time').filter({ visible: true }).inputValue(), '2026-12-04T12:00')
  await page.getByRole('button', { name: 'Scan changes' }).click()
  await page.getByRole('button', { name: 'Details', exact: true }).click()
  await page.getByRole('button', { name: 'Add to evidence' }).click()
  await page.getByRole('button', { name: 'Open source line' }).click()
  await page.getByRole('button', { name: 'Back to investigation' }).click()
  await page.getByRole('tab', { name: 'GlobalProtect' }).click()
  await page.getByRole('button', { name: 'Investigate +/-15 min' }).click()
  await page.getByRole('button', { name: 'Scan timeline' }).click()
  await page.getByRole('button', { name: 'Details', exact: true }).click()
  await page.getByRole('button', { name: 'Close details' }).click()
  await page.getByRole('tab', { name: 'Overview' }).click()
  await page.getByRole('tab', { name: 'File Explorer' }).focus()
  await page.keyboard.press('ArrowRight')
  assert.equal(await page.getByRole('tab', { name: 'Smart Search' }).getAttribute('aria-selected'), 'true')
  await page.getByRole('tab', { name: 'Evidence & TAC Bundle' }).click()
  await page.getByRole('button', { name: 'Search events' }).click()
  await page.getByRole('button', { name: /View event details/ }).click()
  await page.getByRole('button', { name: 'Add to evidence' }).click()
  await page.getByRole('button', { name: 'Investigate +/-15 min' }).click()
  assert.equal(await page.getByLabel('Start source time').filter({ visible: true }).inputValue(), '2026-12-04T11:45')
  await page.getByRole('button', { name: 'Scan timeline' }).click()
  await page.getByRole('button', { name: 'Details', exact: true }).click()
  await page.getByRole('button', { name: 'Open source line' }).click()
  await page.getByRole('button', { name: 'Back to investigation' }).click()
  await page.getByRole('tab', { name: 'Evidence & TAC Bundle' }).click()
  await page.getByRole('button', { name: /Open source at line/ }).click()
  await page.getByRole('button', { name: 'Back to investigation' }).click()
  assert.match(await page.evaluate(() => document.activeElement.textContent), /Open source at line/)
  await page.getByLabel('Keywords (comma separated)').fill('second')
  await page.getByRole('button', { name: 'Search events' }).click()
  await page.getByRole('button', { name: /View event details/ }).click()
  await page.getByRole('button', { name: 'Add to evidence' }).click()
  await page.getByRole('tab', { name: /TAC Evidence Bundle/ }).click()
  assert.equal(await page.locator('.tsf-bundle-item').count(), 3)
  await page.getByLabel('Incident summary (your assessment)').fill('Synthetic incident')
  await page.getByLabel('Investigation start source time').fill('2026-12-04T11:00')
  await page.getByLabel('Investigation end source time').fill('2026-12-04T13:00')
  await page.getByLabel('Engineer findings').fill('Observed failure')
  if (!webview) for (const [name, format, ext] of [['Download evidence text', 'text', 'txt'], ['Download Excel report', 'excel', 'xlsx'],
    ['Download Word report', 'word', 'docx'], ['Download PDF report', 'pdf', 'pdf']]) {
    const downloadPromise = page.waitForEvent('download')
    await page.getByRole('button', { name, exact: true }).click()
    const download = await downloadPromise
    assert.equal(download.suggestedFilename(), format === 'text' ? 'tac_evidence.txt' : 'tac_investigation.' + ext)
    assert.equal((await readFile(await download.path())).toString(), 'synthetic report ' + format)
  }
  if (!webview) {
    assert.equal(reportRequests.length, 4)
    assert.equal(reportRequests[0].description, 'Synthetic incident')
    assert.equal(reportRequests[0].evidence.length, 3)
    assert.deepEqual(Object.keys(reportRequests[0].evidence[0]).sort(), ['end_line', 'file', 'line'])
  }
  await page.getByRole('tab', { name: 'Health Check' }).click()
  await page.getByRole('button', { name: 'Investigate', exact: true }).click()
  await page.getByLabel('Destination address').waitFor()
  assert.equal(await page.getByLabel('Destination address').inputValue(), '192.0.2.0')
  await page.getByRole('button', { name: 'Investigate HA' }).click()
  await page.getByRole('region', { name: 'Network investigation' }).getByText('active', { exact: true }).waitFor()
  await page.getByRole('button', { name: 'Search HA events' }).click()
  await page.getByLabel('Keywords (comma separated)').waitFor()
  assert.equal(await page.getByLabel('Keywords (comma separated)').inputValue(), 'failover,high-availability,ha1,ha2')
  await page.getByRole('button', { name: /View event details/ }).waitFor()
  await page.getByRole('button', { name: 'Reset synthetic session' }).click()
  await page.getByRole('tab', { name: 'Evidence & TAC Bundle' }).click()
  await page.getByRole('tab', { name: /TAC Evidence Bundle/ }).click()
  assert.equal(await page.locator('.tsf-bundle-item').count(), 0)
  await page.getByRole('tab', { name: 'Running Configuration' }).click()
  assert.equal(await page.getByLabel('Baseline configuration').inputValue(), '')
  await page.getByLabel('Baseline configuration').selectOption('running-config.xml')
  await page.getByLabel('Authorized comparison archive').setInputFiles({
    name: 'synthetic.zip', mimeType: 'application/zip', buffer: Buffer.from('synthetic fixture'),
  })
  await page.getByLabel('Comparison configuration').selectOption('other/running-config.xml')
  await page.getByRole('button', { name: 'Compare configurations' }).click()
  await page.getByText('Different devices verified by archived serial evidence.').waitFor()
  await page.getByText('Address: server').waitFor()
  await page.getByRole('button', { name: 'Close comparison archive' }).click()
  await page.getByRole('button', { name: 'Open in Read Config' }).click()
  await page.getByText('Read Config opened').waitFor()
  await page.getByRole('button', { name: 'Return to TSF Explorer' }).click()
  await page.getByText('synthetic-fw').waitFor()
  assert.deepEqual(deletedSessions, ['comparison'])
  assert.deepEqual(errors, [])
  console.log((webview ? 'WebView2' : 'Edge') + ' synthetic workflow passed')
} finally {
  if (webview && temporary) {
    await writeFile(path.join(temporary, 'stop'), 'stop')
    if (hostExit) await Promise.race([hostExit, new Promise(resolve => setTimeout(resolve, 15000))])
    if (host && host.exitCode === null) host.kill()
    if (monitorExit) await Promise.race([monitorExit, new Promise(resolve => setTimeout(resolve, 15000))])
    if (monitorOutput) {
      const result = JSON.parse(monitorOutput)
      console.log('WebView2 memory and cleanup:', result)
      assert.equal(result.remaining_pids.length, 0)
    }
    const resolved = path.resolve(temporary)
    assert.equal(path.dirname(resolved), path.resolve(os.tmpdir()))
    assert.ok(path.basename(resolved).startsWith('fwmigrate-tsf-webview2-'))
    await rm(resolved, { recursive: true, force: true, maxRetries: 20, retryDelay: 300 })
  } else if (browser) {
    await browser.close()
  }
  await server.close()
}
