import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, createSharedVite, loadCjs, nodes } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('renderMarkdownBlocks formats markdown cleanly and escapes text without dangerouslySetInnerHTML', async () => {
  const { renderMarkdownBlocks } = await vite.load('/src/features/chat/markdown.tsx')
  const { ConfigChatWidget } = await vite.load('/src/features/chat/ConfigChatWidget.tsx')
  const md = renderMarkdownBlocks('**ALLOW** via `port1`\n\n- rule `allow-web`\n\n```cli\nset status enable\n```')
  const html = renderToStaticMarkup(createElement('div', null, md))
  assert.ok(html.includes('<strong>ALLOW</strong>'))
  assert.ok(html.includes('<code>port1</code>'))
  assert.ok(html.includes('<ul><li>rule <code>allow-web</code></li></ul>'))
  assert.ok(html.includes('<pre><code>set status enable</code></pre>'))
  const structured = renderToStaticMarkup(createElement('div', null, renderMarkdownBlocks('\\\\### Findings\n- Parent\n  - Child\n---\n<script>unsafe</script>')))
  assert.ok(structured.includes('<h4>Findings</h4>'))
  assert.ok(structured.includes('<ul><li>Parent<ul><li>Child</li></ul></li></ul>'))
  assert.ok(structured.includes('<hr/>'))
  assert.ok(structured.includes('&lt;script&gt;unsafe&lt;/script&gt;'))

  const fabHtml = renderToStaticMarkup(createElement(ConfigChatWidget, {
    vendor: 'FortiGate',
    filename: 'fw.conf',
    preview: { vendor: 'fortigate', sections: {} },
  }))
  assert.ok(fabHtml.includes('id="fw-chat-fab"'))
})

test('chat Markdown renders tables with alignment, inline formatting and safe text', async () => {
  const { renderMarkdownBlocks } = await vite.load('/src/features/chat/markdown.tsx')
  const render = (source) => renderToStaticMarkup(createElement('div', null, renderMarkdownBlocks(source)))
  const html = render([
    '### Summary',
    '| Reason | Impact | Count |',
    '| :--- | :---: | ---: |',
    '| **Legacy** | ' + '\x60port1\x60' + ' | 2 |',
    '| A\\|B | <script>unsafe</script> |',
    '| Extra | Value | 3 | ignored |',
    '',
    'After the table',
  ].join('\n'))
  assert.ok(html.includes('class="fw-chat-table"'))
  assert.ok(html.includes('<th scope="col" style="text-align:left">Reason</th>'))
  assert.ok(html.includes('<th scope="col" style="text-align:center">Impact</th>'))
  assert.ok(html.includes('<th scope="col" style="text-align:right">Count</th>'))
  assert.ok(html.includes('<strong>Legacy</strong>'))
  assert.ok(html.includes('<code>port1</code>'))
  assert.ok(html.includes('A|B'))
  assert.ok(html.includes('&lt;script&gt;unsafe&lt;/script&gt;'))
  assert.ok(html.includes('<td style="text-align:right"></td>'))
  assert.ok(!html.includes('ignored'))
  assert.ok(html.includes('</table></div><p>After the table</p>'))
  assert.ok(render('Name | Value\n--- | ---\nport1 | up').includes('<table>'))
  assert.ok(!render('| A | B |\n| --- |\n| x | y |').includes('<table>'))
  assert.ok(!render('| A | B |\nordinary prose').includes('<table>'))
  const fenced = render(['\x60\x60\x60', '| A | B |', '| --- | --- |', '\x60\x60\x60'].join('\n'))
  assert.ok(fenced.includes('<pre><code>'))
  assert.ok(!fenced.includes('<table>'))
})

test('ConfigChatWidget toggles panel, saves session key, and sends chat prompt', async () => {
  const cleanups = []
  const { hooks, resetCursor, flushEffects } = createHookHarness()
  const chatApi = loadCjs('../src/features/chat/chatApi.ts', {})
  const modExports = loadCjs('../src/features/chat/ConfigChatWidget.tsx', {
    './chatApi': chatApi,
    './chatModes': loadCjs('../src/features/chat/chatModes.ts', {}),
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    './markdown': { renderMarkdownBlocks: (s) => [s] },
  })
  const render = () => {
    resetCursor()
    return nodes(modExports.ConfigChatWidget({
      vendor: 'FortiGate',
      filename: 'edge.conf',
      preview: { vendor: 'fortigate', source_digest: 'synthetic-digest', evidence_id: 'synthetic-evidence', source_evidence: { source_name: 'edge.conf', source_text: 'config system global\nend' } },
    }))
  }

  let tree = render()
  const fab = tree.find((n) => n.props?.id === 'fw-chat-fab')
  fab.props.onClick()
  tree = render()
  assert.ok(tree.some((n) => n.props?.id === 'fw-chat-panel'))
  assert.ok(tree.some((n) => n.props?.className === 'fw-chat-privacy-notice'))

  const origFetch = globalThis.fetch
  const calls = []
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || 'GET', body: init.body, signal: init.signal })
    return {
      ok: true,
      json: async () => ({
        ok: true,
        history: [{ role: 'user', content: 'hi' }, { role: 'assistant', content: 'Summary ready.' }],
        provider: 'gemini', ctc_available: true, can_remember: true,
        key_status: { configured: true, source: 'session', masked: 'AIza...9999' },
      }),
    }
  }
  try {
    cleanups.push(...flushEffects())
    await new Promise((resolve) => setImmediate(resolve))
    tree = render()
    assert.ok(calls.some(c => c.method === 'GET' && c.url.includes('scope=source') && c.url.includes('evidence_id=synthetic-evidence')))
    assert.ok(tree.some(n => n.props?.className === 'fw-chat-msg fw-chat-msg-assistant' && n.props?.children?.includes('Summary ready.')))
    const keyToggle = tree.find((n) => n.props?.id === 'fw-chat-key-toggle')
    keyToggle.props.onClick()
    tree = render()
    assert.ok(tree.some((n) => n.props?.id === 'fw-chat-key-drawer'))
    assert.ok(tree.some((n) => n.props?.id === 'fw-chat-provider'))
    assert.ok(tree.some((n) => n.type === 'input' && n.props?.type === 'checkbox'))
    const apiKey = tree.find((n) => n.type === 'input' && n.props.placeholder?.startsWith('Paste GEMINI_API_KEY'))
    apiKey.props.onChange({ target: { value: 'AIza.synthetic' } })
    tree = render()
    const apiKeyInput = tree.find((n) => n.type === 'input' && n.props.placeholder?.startsWith('Paste GEMINI_API_KEY'))
    let prevented = false
    apiKeyInput.props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: true, keyCode: 13 }, preventDefault() { prevented = true } })
    apiKeyInput.props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: false, keyCode: 229 }, preventDefault() { prevented = true } })
    assert.equal(prevented, false)
    assert.equal(calls.some((c) => c.url === '/api/chat/settings'), false)
    apiKeyInput.props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: false, keyCode: 13 }, preventDefault() {} })
    await new Promise((resolve) => setImmediate(resolve))
    assert.equal(calls.some((c) => c.url === '/api/chat/settings' && c.method === 'POST'), true)
    tree = render()
    const chip = tree.find((n) => n.props?.className === 'fw-chat-suggestion-chip')
    await chip.props.onClick()
    tree = render()
    assert.ok(calls.some((c) => c.url === '/api/chat' && c.method === 'POST'))
    const ask = JSON.parse(calls.find(c => c.url === '/api/chat' && c.method === 'POST').body)
    assert.equal(ask.vendor, 'fortigate')
    assert.equal(ask.source_digest, 'synthetic-digest')
    assert.equal(ask.evidence_id, 'synthetic-evidence')
    assert.ok(!('preview' in ask) && !('source_text' in ask) && !('source' in ask))
    // Close/reopen retains the initialized controller and its local state.
    const stateGets = calls.filter(c => c.method === 'GET').length
    tree.find(n => n.props?.id === 'fw-chat-close').props.onClick()
    tree = render()
    cleanups.push(...flushEffects())
    tree.find(n => n.props?.id === 'fw-chat-fab').props.onClick()
    tree = render()
    cleanups.push(...flushEffects())
    await new Promise(resolve => setImmediate(resolve))
    tree = render()
    assert.ok(tree.some(n => n.props?.className === 'fw-chat-msg fw-chat-msg-assistant' && n.props?.children?.includes('Summary ready.')))
    assert.equal(calls.filter(c => c.method === 'GET').length, stateGets)
  } finally {
    cleanups.reverse().forEach(cleanup => cleanup())
    globalThis.fetch = origFetch
  }
})

test('CTC setup exposes JSON import before provisioning and restores without manual credential controls', async () => {
  const harness = createHookHarness()
  const { ConfigChatWidget } = loadCjs('../src/features/chat/ConfigChatWidget.tsx', {
    './chatApi': loadCjs('../src/features/chat/chatApi.ts', {}),
      './chatModes': loadCjs('../src/features/chat/chatModes.ts', {}),
    react: harness.hooks,
    'react/jsx-runtime': jsxRuntime,
    './markdown': { renderMarkdownBlocks: (s) => [s] },
  })
  const props = { vendor: 'FortiGate', filename: 'synthetic.conf', preview: { vendor: 'fortigate' }, open: true }
  const render = () => {
    harness.resetCursor()
    return nodes(ConfigChatWidget(props))
  }
  const emptyKey = { configured: false, source: null, masked: null }
  let status = {
    provider: 'gemini', ctc_available: false, ctc_import_allowed: true,
    ctc_imported: false, can_remember: true, key_status: emptyKey,
  }
  const calls = []
  const confirmations = []
  let approveImport = true
  const originalFetch = globalThis.fetch
  const originalWindow = globalThis.window
  globalThis.window = { confirm(message) { confirmations.push(message); return approveImport } }
  globalThis.fetch = async (url, init = {}) => {
    const method = init.method || 'GET'
    calls.push({ url, method, body: init.body })
    if (url === '/api/chat/provisioning' && method === 'POST') {
      status = { ...status, provider: 'ctc', ctc_available: true, ctc_imported: true,
        ctc_insecure_http: true, key_status: { configured: true, remembered: true, source: 'session', masked: '****' } }
    }
    if (url === '/api/chat/provisioning' && method === 'DELETE') {
      status = { ...status, provider: 'gemini', ctc_available: false, ctc_imported: false,
        ctc_insecure_http: false, key_status: emptyKey }
    }
    return { ok: true, json: async () => ({ ...status, ok: true }) }
  }
  const tick = () => new Promise(resolve => setImmediate(resolve))
  try {
    let tree = render()
    assert.equal(tree.find(n => n.props?.id === 'fw-chat-panel').type, 'dialog')
    harness.flushEffects()
    await tick()
    tree = render()
    const selector = tree.find(n => n.props?.id === 'fw-chat-provider')
    assert.equal(selector.props.disabled, false)
    assert.equal(tree.find(n => n.type === 'option' && n.props.value === 'ctc').props.disabled, false)
    selector.props.onChange({ target: { value: 'ctc' } })
    tree = render()
    const input = tree.find(n => n.props?.id === 'fw-chat-provider-file')
    assert.equal(input.props.accept, '.json,application/json')
    assert.equal(input.props.disabled, false)
    assert.ok(!tree.some(n => n.props?.id === 'fw-chat-key-input'))
    assert.ok(!tree.some(n => n.type === 'textarea'))
    assert.equal(calls.filter(c => c.url === '/api/chat/settings').length, 0)

    const payload = { schema_version: 1, provider: 'ctc', enabled: 1,
      base_url: 'http://10.0.0.5/api', model: 'synthetic', api_key: 'synthetic-token', allow_http: 1 }
    const content = JSON.stringify(payload)
    const chooseFile = (control, text, name = 'provider.json') => control.props.onChange({
      currentTarget: { files: [{ name, size: text.length, text: async () => text }], value: 'file' },
    })
    chooseFile(input, 'invalid json')
    await tick()
    assert.equal(calls.filter(c => c.url === '/api/chat/provisioning').length, 0)
    approveImport = false
    chooseFile(render().find(n => n.props?.id === 'fw-chat-provider-file'), content)
    await tick()
    assert.equal(calls.filter(c => c.url === '/api/chat/provisioning').length, 0)
    approveImport = true
    chooseFile(render().find(n => n.props?.id === 'fw-chat-provider-file'), content)
    await tick()
    assert.equal(calls.filter(c => c.url === '/api/chat/provisioning' && c.method === 'POST').length, 1)
    assert.deepEqual(JSON.parse(calls.find(c => c.url === '/api/chat/provisioning').body), payload)
    assert.match(confirmations[0], /10\.0\.0\.5/)
    assert.ok(!confirmations[0].includes(payload.api_key))
    tree = render()
    assert.equal(tree.find(n => n.props?.id === 'fw-chat-provider').props.value, 'ctc')
    assert.ok(tree.some(n => n.type === 'textarea'))
    assert.ok(!tree.some(n => n.props?.id === 'fw-chat-provider-file'))
    assert.ok(!tree.some(n => n.props?.id === 'fw-chat-key-input'))
    assert.ok(tree.some(n => n.props?.className === 'fw-chat-privacy-notice' && n.props.role === 'alert'))
    tree.find(n => n.props?.id === 'fw-chat-key-toggle').props.onClick()
    tree = render()
    assert.equal(tree.find(n => n.props?.id === 'fw-chat-provider-file').props['aria-label'], 'Replace provider JSON')
    assert.ok(!tree.some(n => n.type === 'input' && n.props.type === 'checkbox'))
    assert.ok(!tree.some(n => n.props?.id === 'fw-chat-key-input'))
    chooseFile(tree.find(n => n.props?.id === 'fw-chat-provider-file'), JSON.stringify({ ...payload, api_key: 'rotated-synthetic-token' }))
    await tick()
    assert.equal(calls.filter(c => c.url === '/api/chat/provisioning' && c.method === 'POST').length, 2)
    tree = render()
    tree.find(n => n.props?.id === 'fw-chat-key-toggle').props.onClick()
    tree = render()

    // A fresh component restores the provider from the backend without setup.
    const fresh = createHookHarness()
    const freshWidget = loadCjs('../src/features/chat/ConfigChatWidget.tsx', {
      './chatApi': loadCjs('../src/features/chat/chatApi.ts', {}),
      './chatModes': loadCjs('../src/features/chat/chatModes.ts', {}),
      react: fresh.hooks, 'react/jsx-runtime': jsxRuntime, './markdown': { renderMarkdownBlocks: s => [s] },
    }).ConfigChatWidget
    fresh.resetCursor()
    freshWidget(props)
    fresh.flushEffects()
    await tick()
    fresh.resetCursor()
    const restored = nodes(freshWidget(props))
    assert.equal(restored.find(n => n.props?.id === 'fw-chat-provider').props.value, 'ctc')
    assert.ok(restored.some(n => n.type === 'textarea'))
    assert.ok(!restored.some(n => n.props?.id === 'fw-chat-provider-file'))

    tree.find(n => n.type === 'button' && n.props.children === 'Remove provider').props.onClick()
    await tick()
    tree = render()
    assert.equal(tree.find(n => n.props?.id === 'fw-chat-provider').props.value, 'gemini')
    assert.ok(tree.some(n => n.props?.id === 'fw-chat-key-input'))
    assert.ok(!tree.some(n => n.type === 'textarea'))

    // Public/LAN permission flags must not expose import.
    status = { ...status, ctc_import_allowed: false, can_remember: false }
    const publicHarness = createHookHarness()
    const publicWidget = loadCjs('../src/features/chat/ConfigChatWidget.tsx', {
      './chatApi': loadCjs('../src/features/chat/chatApi.ts', {}),
      './chatModes': loadCjs('../src/features/chat/chatModes.ts', {}),
      react: publicHarness.hooks, 'react/jsx-runtime': jsxRuntime, './markdown': { renderMarkdownBlocks: s => [s] },
    }).ConfigChatWidget
    publicHarness.resetCursor()
    publicWidget(props)
    publicHarness.flushEffects()
    await tick()
    publicHarness.resetCursor()
    const publicTree = nodes(publicWidget(props))
    assert.equal(publicTree.find(n => n.type === 'option' && n.props.value === 'ctc').props.disabled, true)
    assert.ok(!publicTree.some(n => n.props?.id === 'fw-chat-provider-file'))
  } finally {
    globalThis.fetch = originalFetch
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
  }
})

test('UpdateChecker waits for approval before downloading an available desktop update', async () => {
  const { UpdateChecker } = await vite.load('/src/components/layout/UpdateChecker.tsx')
  assert.ok(renderToStaticMarkup(createElement(UpdateChecker, { collapsed: false })).includes('Check update'))

  const { hooks, resetCursor } = createHookHarness()
  const modExports = loadCjs('../src/components/layout/UpdateChecker.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../platform/desktop/bridge': { getDesktopApi: () => globalThis.window?.pywebview?.api },
  })
  const originalStorage = globalThis.sessionStorage
  const originalFetch = globalThis.fetch
  const memory = new Map()
  const calls = []
  globalThis.sessionStorage = {
    getItem: (key) => memory.get(key) ?? null,
    setItem: (key, value) => memory.set(key, value),
  }
  globalThis.fetch = async (url, init = {}) => {
    calls.push(`${init.method || 'GET'} ${url}`)
    return {
      ok: true,
      json: async () => url === '/api/update/check'
        ? { mode: 'desktop', checked: true, current_version: '0.0.5', latest_version: '0.0.6', update_available: true, can_auto_install: true, install_method: 'installer' }
        : { ok: true, method: 'installer', message: 'Update v0.0.6 verified and launched.' },
    }
  }
  try {
    resetCursor()
    const tree = nodes(modExports.UpdateChecker({ collapsed: false }))
    await tree.find((node) => node.props?.className === 'fw-update-check-link').props.onClick()
    await new Promise((resolve) => setTimeout(resolve, 10))
    assert.deepEqual(calls, ['GET /api/update/check'])
    resetCursor()
    const downloadButton = nodes(modExports.UpdateChecker({ collapsed: false })).find((node) => node.type === 'button' && node.props?.children === 'Download Update')
    await downloadButton.props.onClick()
    await new Promise((resolve) => setTimeout(resolve, 10))
    assert.deepEqual(calls, ['GET /api/update/check', 'POST /api/update/install'])
  } finally {
    globalThis.fetch = originalFetch
    globalThis.sessionStorage = originalStorage
  }
})

test('UpdateChecker stages first and sends only the staged attempt ID after install approval', async () => {
  const { hooks, resetCursor } = createHookHarness()
  const modExports = loadCjs('../src/components/layout/UpdateChecker.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../platform/desktop/bridge': { getDesktopApi: () => globalThis.window?.pywebview?.api },
  })
  const originalStorage = globalThis.sessionStorage
  const originalFetch = globalThis.fetch
  const originalWindow = globalThis.window
  const memory = new Map()
  const bridgeCalls = []
  globalThis.sessionStorage = { getItem: (key) => memory.get(key) ?? null, setItem: (key, value) => memory.set(key, value) }
  globalThis.window = { pywebview: { api: { install_update: async (...args) => { bridgeCalls.push(args); return { ok: true } } } } }
  globalThis.fetch = async (url) => ({
    ok: true,
    json: async () => url === '/api/update/check'
      ? { mode: 'desktop', checked: true, current_version: '0.0.9', latest_version: '1.0.0', update_available: true, can_auto_install: true, install_method: 'installer' }
      : url === '/api/update/prepare-shutdown'
        ? { success: true, drained: true }
        : { ok: true, staged: true, attempt_id: 'a'.repeat(32), message: 'Ready' },
  })
  try {
    resetCursor()
    let tree = nodes(modExports.UpdateChecker({ collapsed: false }))
    await tree.find((node) => node.props?.className === 'fw-update-check-link').props.onClick()
    await new Promise((resolve) => setTimeout(resolve, 10))
    resetCursor()
    tree = nodes(modExports.UpdateChecker({ collapsed: false }))
    await tree.find((node) => node.type === 'button' && node.props?.children === 'Download Update').props.onClick()
    await new Promise((resolve) => setTimeout(resolve, 10))
    assert.deepEqual(bridgeCalls, [])
    resetCursor()
    tree = nodes(modExports.UpdateChecker({ collapsed: false }))
    await tree.find((node) => node.type === 'button' && node.props?.children === 'Install Update').props.onClick()
    await new Promise((resolve) => setTimeout(resolve, 10))
    assert.deepEqual(bridgeCalls, [['a'.repeat(32)]])
  } finally {
    globalThis.fetch = originalFetch
    globalThis.sessionStorage = originalStorage
    globalThis.window = originalWindow
  }
})

test('UpdateChecker displays a native verification failure once and offers retry', async () => {
  const { hooks, resetCursor, flushEffects } = createHookHarness()
  const error = 'The release manifest signature is invalid or untrusted.'
  const api = { update_check: async () => ({}), update_download: async () => ({ ok: false, error }) }
  const modExports = loadCjs('../src/components/layout/UpdateChecker.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../platform/desktop/bridge': { getDesktopApi: () => api },
  })
  const originalStorage = globalThis.sessionStorage
  const originalWindow = globalThis.window
  globalThis.sessionStorage = { getItem: () => JSON.stringify({ savedAt: Date.now(), data: {
    mode: 'desktop', checked: true, current_version: '1.0.0', latest_version: '1.0.1', update_available: true, can_auto_install: true,
  } }) }
  const testWindow = new EventTarget()
  testWindow.setTimeout = () => 0
  testWindow.clearTimeout = () => undefined
  globalThis.window = testWindow
  try {
    const tree = nodes(modExports.UpdateChecker({}))
    flushEffects()
    tree.find((node) => node.props?.children === 'Download Update').props.onClick()
    await new Promise((resolve) => setImmediate(resolve))
    window.dispatchEvent(new CustomEvent('fw-native-event', {
      detail: { name: 'update_progress', payload: { state: 'failed', message: error } },
    }))
    resetCursor()
    const failed = nodes(modExports.UpdateChecker({}))
    assert.deepEqual(failed.filter((node) => node.props?.children === error).map((node) => node.props.className), ['fw-update-error'])
    assert.ok(failed.some((node) => node.props?.children === 'Retry Update'))
  } finally {
    globalThis.sessionStorage = originalStorage
    globalThis.window = originalWindow
  }
})

test('UpdateChecker shows a concise manual network failure instead of reporting Offline', async () => {
  const { hooks, resetCursor, flushEffects } = createHookHarness()
  let checkCalls = 0
  const modExports = loadCjs('../src/components/layout/UpdateChecker.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../platform/desktop/bridge': { getDesktopApi: () => ({
      update_check: async () => { checkCalls += 1; throw new Error('Release metadata request timed out.') },
    }) },
  })
  const originalStorage = globalThis.sessionStorage
  const originalWindow = globalThis.window
  globalThis.sessionStorage = { getItem: () => null, setItem: () => undefined }
  const testWindow = new EventTarget()
  testWindow.setTimeout = () => 0
  globalThis.window = testWindow
  try {
    resetCursor()
    let tree = nodes(modExports.UpdateChecker({ collapsed: false }))
    flushEffects()
    resetCursor()
    tree = nodes(modExports.UpdateChecker({ collapsed: false }))
    await tree.find((node) => node.props?.className === 'fw-update-check-link').props.onClick()
    await new Promise((resolve) => setTimeout(resolve, 10))
    assert.equal(checkCalls, 1)
    resetCursor()
    tree = nodes(modExports.UpdateChecker({ collapsed: false }))
    assert.equal(tree.find((node) => node.props?.className === 'fw-update-check-link').props.children, 'Check failed')
    assert.ok(tree.some((node) => node.props?.className === 'fw-update-error' && node.props.children === 'Unable to reach update server. Try again.'))
    assert.ok(!tree.some((node) => node.props?.children === 'Offline'))
  } finally {
    globalThis.sessionStorage = originalStorage
    globalThis.window = originalWindow
  }
})

test('UpdateChecker immediately shows the launcher version and ignores a previous installation cache', () => {
  const { hooks } = createHookHarness()
  const { UpdateChecker } = loadCjs('../src/components/layout/UpdateChecker.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../platform/desktop/bridge': { getDesktopApi: () => ({ app_version: '1.2.3', update_check: async () => {} }) },
  })
  const originalStorage = globalThis.sessionStorage
  globalThis.sessionStorage = { getItem: () => JSON.stringify({ savedAt: Date.now(), data: {
    mode: 'desktop', checked: true, current_version: '1.2.2', latest_version: '1.2.3', update_available: true, can_auto_install: true,
  } }) }
  try {
    const tree = nodes(UpdateChecker({}))
    assert.ok(tree.some((node) => node.type === 'span' && node.props.children === 'v1.2.3'))
    assert.equal(tree.some((node) => node.props?.className === 'fw-update-box'), false)
  } finally {
    globalThis.sessionStorage = originalStorage
  }
})

test('UpdateChecker drops expired cache entries and coalesces simultaneous checks', async () => {
  const { hooks, resetCursor } = createHookHarness()
  let calls = 0
  let resolveCheck
  const api = { update_check: () => { calls += 1; return new Promise((resolve) => { resolveCheck = resolve }) } }
  const modExports = loadCjs('../src/components/layout/UpdateChecker.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../platform/desktop/bridge': { getDesktopApi: () => api },
  })
  const originalStorage = globalThis.sessionStorage
  const originalWindow = globalThis.window
  globalThis.sessionStorage = { getItem: () => JSON.stringify({ savedAt: Date.now() - 7 * 60 * 60 * 1000, data: {
    mode: 'desktop', checked: true, current_version: '0.9.0', latest_version: '9.9.9', update_available: true, can_auto_install: true,
  } }), setItem() {} }
  const testWindow = new EventTarget()
  testWindow.setTimeout = () => 0
  testWindow.clearTimeout = () => undefined
  globalThis.window = testWindow
  try {
    resetCursor()
    let tree = nodes(modExports.UpdateChecker({}))
    assert.equal(tree.some((node) => node.props?.className === 'fw-update-box'), false, 'expired update notice is not shown')
    const check = tree.find((node) => node.props?.className === 'fw-update-check-link').props.onClick
    check()
    check()
    assert.equal(calls, 1, 'manual requests share the active check')
    resolveCheck({ mode: 'desktop', checked: true, current_version: '1.0.0', latest_version: '1.0.1', update_available: true, can_auto_install: true })
    await new Promise((resolve) => setImmediate(resolve))
    resetCursor()
    tree = nodes(modExports.UpdateChecker({}))
    assert.ok(tree.some((node) => node.props?.className === 'fw-update-box'))
  } finally {
    globalThis.sessionStorage = originalStorage
    globalThis.window = originalWindow
  }
})

test('UpdateChecker uses native release checking and download staging in the desktop app', async () => {
  const { hooks, resetCursor } = createHookHarness()
  const modExports = loadCjs('../src/components/layout/UpdateChecker.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../platform/desktop/bridge': { getDesktopApi: () => globalThis.window?.pywebview?.api },
  })
  const originalStorage = globalThis.sessionStorage
  const originalFetch = globalThis.fetch
  const originalWindow = globalThis.window
  const calls = []
  globalThis.sessionStorage = { getItem: () => null, setItem: () => undefined }
  globalThis.window = {
    pywebview: { api: {
      update_check: async () => {
        calls.push('native-check')
        return { mode: 'desktop', checked: true, current_version: '1.0.0', latest_version: '1.0.1', update_available: true, can_auto_install: true, install_method: 'installer' }
      },
      update_download: async () => {
        calls.push('native-download')
        return { ok: true, staged: true, attempt_id: 'b'.repeat(32), message: 'Verified' }
      },
      install_update: async () => ({ ok: true }),
    } },
    setTimeout: (fn) => setTimeout(fn, 0),
  }
  globalThis.fetch = async () => { throw new Error('Desktop update should not call Flask check or download routes') }
  try {
    resetCursor()
    let tree = nodes(modExports.UpdateChecker({ collapsed: false }))
    await tree.find((node) => node.props?.className === 'fw-update-check-link').props.onClick()
    await new Promise((resolve) => setTimeout(resolve, 10))
    assert.deepEqual(calls, ['native-check'])
    resetCursor()
    tree = nodes(modExports.UpdateChecker({ collapsed: false }))
    await tree.find((node) => node.type === 'button' && node.props?.children === 'Download Update').props.onClick()
    await new Promise((resolve) => setTimeout(resolve, 10))
    assert.deepEqual(calls, ['native-check', 'native-download'])
    resetCursor()
    assert.ok(nodes(modExports.UpdateChecker({ collapsed: false })).some((node) => node.type === 'button' && node.props?.children === 'Install Update'))
  } finally {
    globalThis.sessionStorage = originalStorage
    globalThis.fetch = originalFetch
    globalThis.window = originalWindow
  }
})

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

test('workspace chat supports general and tool modes without source preview', async () => {
  const { ConfigChatWidget } = await vite.load('/src/features/chat/ConfigChatWidget.tsx')
  for (const mode of ['general', 'collect', 'migration', 'sanitize', 'portable_cli']) {
    const html = renderToStaticMarkup(createElement(ConfigChatWidget, { mode, vendor: 'firewall', filename: '', open: true }))
    assert.ok(html.includes('Firewall Assistant'))
    assert.ok(html.includes('No result context'))
  }
  const api = loadCjs('../src/features/chat/chatApi.ts', {})
  assert.equal(api.workspaceChatStatePath('sanitize', 'revision-1'), '/api/chat?scope=workspace&workspace_mode=sanitize&context_revision=revision-1')
})


test('closing chat during inference preserves request, draft and unread response', async () => {
  const harness = createHookHarness()
  const { ConfigChatWidget } = loadCjs('../src/features/chat/ConfigChatWidget.tsx', {
    './chatApi': loadCjs('../src/features/chat/chatApi.ts', {}),
    './chatModes': loadCjs('../src/features/chat/chatModes.ts', {}),
    react: harness.hooks,
    'react/jsx-runtime': jsxRuntime,
    './markdown': { renderMarkdownBlocks: s => [s] },
  })
  let open = true
  const statuses = []
  const onStatusChange = status => statuses.push(status)
  const render = () => {
    harness.resetCursor()
    return nodes(ConfigChatWidget({ vendor: 'firewall', filename: '', mode: 'general',
      open, onOpenChange: next => { open = next }, onStatusChange, hideFloatingTrigger: true }))
  }
  const originalFetch = globalThis.fetch
  const calls = []
  let resolveReply
  const settings = { provider: 'gemini', key_status: { configured: true, source: 'session', masked: 'test' } }
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || 'GET' })
    if (init.method === 'POST') return new Promise(resolve => { resolveReply = resolve })
    return { ok: true, json: async () => ({ ...settings, history: [] }) }
  }
  const settle = () => new Promise(resolve => setImmediate(resolve))
  const cleanups = []
  const flush = () => cleanups.push(...harness.flushEffects())
  try {
    render(); flush(); await settle()
    let tree = render(); flush()
    const chip = tree.find(n => n.props?.className === 'fw-chat-suggestion-chip')
    assert.ok(chip)
    chip.props.onClick()
    await settle()
    tree = render(); flush()
    assert.equal(statuses.at(-1), 'processing')
    assert.ok(tree.some(n => n.props?.className === 'fw-chat-progress'))
    tree.find(n => n.props?.id === 'fw-chat-close').props.onClick()
    render(); flush()
    open = true
    tree = render(); flush()
    assert.equal(calls.filter(c => c.method === 'GET').length, 1)
    assert.ok(tree.some(n => n.props?.className === 'fw-chat-progress'))
    const input = tree.find(n => n.type === 'textarea')
    assert.equal(input.props.disabled, false)
    input.props.onChange({ target: { value: 'Next question draft' } })
    tree = render(); flush()
    assert.equal(tree.find(n => n.props?.['aria-label'] === 'Send question').props.disabled, true)
    open = false
    render(); flush()
    assert.ok(resolveReply)
    resolveReply({ ok: true, json: async () => ({ ...settings, ok: true, reply: 'Completed while hidden.' }) })
    await settle()
    render(); flush()
    assert.equal(statuses.at(-1), 'unread')
    open = true
    tree = render(); flush()
    assert.ok(tree.some(n => n.props?.className === 'fw-chat-msg fw-chat-msg-assistant' &&
      n.props.children.includes('Completed while hidden.')))
    assert.equal(tree.find(n => n.type === 'textarea').props.value, 'Next question draft')
    assert.equal(tree.find(n => n.props?.['aria-label'] === 'Send question').props.disabled, false)
    assert.equal(calls.filter(c => c.method === 'GET').length, 1)
    assert.equal(calls.filter(c => c.method === 'POST').length, 1)
    assert.equal(statuses.at(-1), 'idle')
  } finally {
    cleanups.reverse().forEach(cleanup => cleanup())
    globalThis.fetch = originalFetch
  }
})


test('UpdateChecker delays startup, retries once silently and clears failure on manual success', async () => {
  const { hooks, resetCursor, flushEffects } = createHookHarness()
  let calls = 0
  const api = { update_check: async () => {
    calls += 1
    return calls <= 3
      ? { mode: 'desktop', checked: false, current_version: '1.0.0', update_available: false, can_auto_install: false, error: '<urlopen error [Errno 11001] getaddrinfo failed>' }
      : { mode: 'desktop', checked: true, current_version: '1.0.0', latest_version: '1.0.0', update_available: false, can_auto_install: false }
  } }
  const { UpdateChecker } = loadCjs('../src/components/layout/UpdateChecker.tsx', {
    react: hooks, 'react/jsx-runtime': jsxRuntime,
    '../../platform/desktop/bridge': { getDesktopApi: () => api },
  })
  const originalStorage = globalThis.sessionStorage
  const originalWindow = globalThis.window
  const saved = []
  const timers = new Map()
  let timerId = 0
  const testWindow = new EventTarget()
  testWindow.setTimeout = (fn, ms) => { timers.set(++timerId, { fn, ms }); return timerId }
  testWindow.clearTimeout = id => timers.delete(id)
  globalThis.window = testWindow
  globalThis.sessionStorage = { getItem: () => null, setItem: (...args) => saved.push(args) }
  function render() { resetCursor(); const tree = nodes(UpdateChecker({})); flushEffects(); return tree }
  async function fire(ms) {
    const entry = [...timers].find(([, item]) => item.ms === ms)
    assert.ok(entry, 'expected scheduled timer: ' + ms)
    timers.delete(entry[0])
    entry[1].fn()
    await new Promise(resolve => setImmediate(resolve))
  }
  try {
    render()
    assert.equal(calls, 0)
    await fire(4000)
    let tree = render()
    assert.equal(calls, 1)
    assert.ok(!tree.some(node => node.props?.className === 'fw-update-error'))
    assert.equal(saved.length, 0)
    await fire(3000)
    tree = render()
    assert.equal(calls, 2)
    assert.equal(timers.size, 0, 'only one automatic retry')
    assert.ok(!tree.some(node => node.props?.className === 'fw-update-error'))
    tree.find(node => node.props?.className === 'fw-update-check-link').props.onClick()
    await new Promise(resolve => setImmediate(resolve))
    tree = render()
    assert.ok(tree.some(node => node.props?.children === 'Unable to reach update server. Try again.'))
    tree.find(node => node.props?.className === 'fw-update-check-link').props.onClick()
    await new Promise(resolve => setImmediate(resolve))
    tree = render()
    assert.equal(calls, 4)
    assert.equal(saved.length, 1)
    assert.ok(tree.some(node => node.props?.children === 'Up to date ✓'))
    assert.ok(!tree.some(node => node.props?.className === 'fw-update-error'))
  } finally {
    globalThis.window = originalWindow
    globalThis.sessionStorage = originalStorage
  }
})
