import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, createSharedVite, loadCjs, nodes } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

function loadChatWidget(hooks) {
  const styles = new Proxy({}, { get: (_target, prop) => String(prop) })
  const chatApi = loadCjs('../src/features/chat/chatApi.ts', {})
  const chatModes = loadCjs('../src/features/chat/chatModes.ts', {})
  const { Button } = loadCjs('../src/components/common/Button.tsx', { 'react/jsx-runtime': jsxRuntime })
  const { AlertBox } = loadCjs('../src/components/common/AlertBox.tsx', { 'react/jsx-runtime': jsxRuntime, './Button': { Button } })
  const { CollapsibleSection } = loadCjs('../src/components/common/CollapsibleSection.tsx', { 'react/jsx-runtime': jsxRuntime })
  const { FormGrid } = loadCjs('../src/components/common/FormGrid.tsx', { 'react/jsx-runtime': jsxRuntime })
  const { LoadingState } = loadCjs('../src/components/common/LoadingState.tsx', { 'react/jsx-runtime': jsxRuntime })
  const { PropertyTable } = loadCjs('../src/components/common/PropertyTable.tsx', {
    'react/jsx-runtime': jsxRuntime,
    './PropertyTable.module.css': styles,
  })
  const useChatSettings = loadCjs('../src/features/chat/useChatSettings.ts', {
    react: hooks,
    './chatApi': chatApi,
  })
  const useChatSession = loadCjs('../src/features/chat/useChatSession.ts', {
    react: hooks,
    './chatApi': chatApi,
  })
  const ChatSettings = loadCjs('../src/features/chat/ChatSettings.tsx', {
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/Button': { Button },
    '../../components/common/CollapsibleSection': { CollapsibleSection },
    '../../components/common/FormGrid': { FormGrid },
    '../../components/common/PropertyTable': { PropertyTable },
    './useChatSettings': useChatSettings,
    './ConfigChatWidget.module.css': styles,
  })
  const ChatMessages = loadCjs('../src/features/chat/ChatMessages.tsx', {
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/Button': { Button },
    '../../components/common/LoadingState': { LoadingState },
    './markdown': { renderMarkdownBlocks: (s) => [s] },
    './chatModes': chatModes,
    './useChatSettings': useChatSettings,
    './ChatSettings': ChatSettings,
    './ConfigChatWidget.module.css': styles,
  })
  const { ConfigChatWidget } = loadCjs('../src/features/chat/ConfigChatWidget.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/AlertBox': { AlertBox },
    '../../components/common/Button': { Button },
    './chatModes': chatModes,
    './useChatSettings': useChatSettings,
    './useChatSession': useChatSession,
    './ChatSettings': ChatSettings,
    './ChatMessages': ChatMessages,
    './ConfigChatWidget.module.css': styles,
  })
  const chatComponents = new Set([Button, AlertBox, CollapsibleSection, FormGrid, LoadingState, PropertyTable, ChatSettings.ChatImportControl, ChatSettings.ChatManualKeyControl, ChatSettings.ChatSettingsDrawer, ChatMessages.ChatMessages])
  const expandChat = (node) => {
    if (Array.isArray(node)) return node.flatMap(expandChat)
    if (node && typeof node === 'object') {
      if (chatComponents.has(node.type)) return expandChat(node.type(node.props))
      return [node, ...expandChat(node.props?.children)]
    }
    return []
  }
  return { ConfigChatWidget, expandChat }
}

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
  const { ConfigChatWidget, expandChat } = loadChatWidget(hooks)
  const render = () => {
    resetCursor()
    return expandChat(ConfigChatWidget({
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
  assert.ok(tree.some((n) => n.props?.className === 'privacyText' && n.props.role === 'note'))

  const origFetch = globalThis.fetch
  const calls = []
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || 'GET', body: init.body, signal: init.signal })
    return {
      ok: true,
      json: async () => ({
        ok: true,
        history: [{ role: 'user', content: 'hi' }, { role: 'assistant', content: 'Summary ready.' }],
        provider: 'ctc', ctc_available: true, can_remember: true,
        key_status: { configured: true, source: 'session', masked: '****' },
      }),
    }
  }
  try {
    cleanups.push(...flushEffects())
    await new Promise((resolve) => setImmediate(resolve))
    tree = render()
    assert.ok(calls.some(c => c.method === 'GET' && c.url.includes('scope=source') && c.url.includes('evidence_id=synthetic-evidence')))
    assert.ok(tree.some(n => String(n.props?.className ?? '').includes('msgAssistant') && n.props?.children?.includes('Summary ready.')))
    const keyToggle = tree.find((n) => n.props?.id === 'fw-chat-key-toggle')
    keyToggle.props.onClick()
    tree = render()
    assert.ok(tree.some((n) => n.props?.id === 'fw-chat-key-drawer'))
    assert.ok(!tree.some((n) => n.props?.id === 'fw-chat-provider'))
    assert.ok(tree.some((n) => n.type === 'input' && n.props?.type === 'checkbox'))
    const apiKey = tree.find((n) => n.type === 'input' && n.props.placeholder?.startsWith('Enter authorized API token'))
    apiKey.props.onChange({ target: { value: 'synthetic-token' } })
    tree = render()
    const apiKeyInput = tree.find((n) => n.type === 'input' && n.props.placeholder?.startsWith('Enter authorized API token'))
    let prevented = false
    apiKeyInput.props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: true, keyCode: 13 }, preventDefault() { prevented = true } })
    apiKeyInput.props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: false, keyCode: 229 }, preventDefault() { prevented = true } })
    assert.equal(prevented, false)
    assert.equal(calls.some((c) => c.url === '/api/chat/settings'), false)
    apiKeyInput.props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: false, keyCode: 13 }, preventDefault() {} })
    await new Promise((resolve) => setImmediate(resolve))
    assert.equal(calls.some((c) => c.url === '/api/chat/settings' && c.method === 'POST'), true)
    tree = render()
    const chip = tree.find((n) => n.type === 'button' && String(n.props?.className ?? '').includes('suggestion'))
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
    assert.ok(tree.some(n => String(n.props?.className ?? '').includes('msgAssistant') && n.props?.children?.includes('Summary ready.')))
    assert.equal(calls.filter(c => c.method === 'GET').length, stateGets)
  } finally {
    cleanups.reverse().forEach(cleanup => cleanup())
    globalThis.fetch = origFetch
  }
})

test('CTC setup exposes JSON import before provisioning and restores without manual credential controls', async () => {
  const harness = createHookHarness()
  const { ConfigChatWidget, expandChat } = loadChatWidget(harness.hooks)
  const props = { vendor: 'FortiGate', filename: 'synthetic.conf', preview: { vendor: 'fortigate' }, open: true }
  const render = () => {
    harness.resetCursor()
    return expandChat(ConfigChatWidget(props))
  }
  const emptyKey = { configured: false, source: null, masked: null }
  let status = {
    provider: 'ctc', ctc_available: false, ctc_import_allowed: true,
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
      status = { ...status, provider: 'ctc', ctc_available: false, ctc_imported: false,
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
    assert.ok(!tree.some(n => n.props?.id === 'fw-chat-provider'))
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
    assert.ok(!tree.some(n => n.props?.id === 'fw-chat-provider'))
    assert.ok(tree.some(n => n.type === 'textarea'))
    assert.ok(!tree.some(n => n.props?.id === 'fw-chat-provider-file'))
    assert.ok(!tree.some(n => n.props?.id === 'fw-chat-key-input'))
    assert.ok(tree.some(n => String(n.props?.className ?? '').includes('ui-alert-warn')))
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
    const freshLoaded = loadChatWidget(fresh.hooks)
    fresh.resetCursor()
    freshLoaded.ConfigChatWidget(props)
    fresh.flushEffects()
    await tick()
    fresh.resetCursor()
    const restored = freshLoaded.expandChat(freshLoaded.ConfigChatWidget(props))
    assert.ok(!restored.some(n => n.props?.id === 'fw-chat-provider'))
    assert.ok(restored.some(n => n.type === 'textarea'))
    assert.ok(!restored.some(n => n.props?.id === 'fw-chat-provider-file'))

    tree.find(n => n.type === 'button' && n.props.children === 'Remove provider').props.onClick()
    await tick()
    tree = render()
    assert.ok(tree.some(n => n.props?.id === 'fw-chat-provider-file'))
    assert.ok(!tree.some(n => n.props?.id === 'fw-chat-key-input'))
    assert.ok(!tree.some(n => n.type === 'textarea'))

    // Public/LAN permission flags must not expose import.
    status = { ...status, ctc_import_allowed: false, can_remember: false }
    const publicHarness = createHookHarness()
    const publicLoaded = loadChatWidget(publicHarness.hooks)
    publicHarness.resetCursor()
    publicLoaded.ConfigChatWidget(props)
    publicHarness.flushEffects()
    await tick()
    publicHarness.resetCursor()
    const publicTree = publicLoaded.expandChat(publicLoaded.ConfigChatWidget(props))
    assert.ok(!publicTree.some(n => n.props?.id === 'fw-chat-key-input'))
    assert.ok(!publicTree.some(n => n.props?.id === 'fw-chat-provider-file'))
  } finally {
    globalThis.fetch = originalFetch
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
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
    assert.match(html, /<h2[^>]*id="fw-chat-title"[^>]*>CTC AI<\/h2>/)
    assert.ok(html.includes('No result context'))
  }
  const api = loadCjs('../src/features/chat/chatApi.ts', {})
  assert.equal(api.workspaceChatStatePath('sanitize', 'revision-1'), '/api/chat?scope=workspace&workspace_mode=sanitize&context_revision=revision-1')
})


test('closing chat during inference preserves request, draft and unread response', async () => {
  const harness = createHookHarness()
  const { ConfigChatWidget, expandChat } = loadChatWidget(harness.hooks)
  let open = true
  const statuses = []
  const onStatusChange = status => statuses.push(status)
  const render = () => {
    harness.resetCursor()
    return expandChat(ConfigChatWidget({ vendor: 'firewall', filename: '', mode: 'general',
      open, onOpenChange: next => { open = next }, onStatusChange, hideFloatingTrigger: true }))
  }
  const originalFetch = globalThis.fetch
  const calls = []
  let resolveReply
  const settings = { provider: 'ctc', ctc_available: true, key_status: { configured: true, source: 'session', masked: 'test' } }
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
    const chip = tree.find(n => n.type === 'button' && String(n.props?.className ?? '').includes('suggestion'))
    assert.ok(chip)
    chip.props.onClick()
    await settle()
    tree = render(); flush()
    assert.equal(statuses.at(-1), 'processing')
    assert.ok(tree.some(n => n.props?.role === 'status' && String(n.props?.children ?? '').includes('Processing request')))
    tree.find(n => n.props?.id === 'fw-chat-close').props.onClick()
    render(); flush()
    open = true
    tree = render(); flush()
    assert.equal(calls.filter(c => c.method === 'GET').length, 1)
    assert.ok(tree.some(n => n.props?.role === 'status' && String(n.props?.children ?? '').includes('Processing request')))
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
    assert.ok(tree.some(n => String(n.props?.className ?? '').includes('msgAssistant') &&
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

