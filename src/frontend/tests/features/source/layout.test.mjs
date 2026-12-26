import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as jsxRuntime from 'react/jsx-runtime'
import { detectUploadKind } from '../../../src/features/source/autoDetect.ts'
import { createHookHarness, createSharedVite, loadCjs, nodes } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('detectUploadKind classifies FortiGate, Palo Alto XML, Check Point, Juniper SRX, TSF ZIP, and unknown files', () => {
  assert.equal(detectUploadKind('panorama.xml'), 'palo_alto')
  assert.equal(detectUploadKind('PAN-OS.XML'), 'palo_alto')
  assert.equal(detectUploadKind('srx.set'), 'juniper_srx')
  assert.equal(detectUploadKind('edge.conf'), 'fortigate')
  assert.equal(detectUploadKind('branch.cfg'), 'fortigate')
  assert.equal(detectUploadKind('backup.txt'), 'fortigate')
  assert.equal(detectUploadKind('initial'), 'checkpoint')
  assert.equal(detectUploadKind('initial_14.2v1'), 'checkpoint')
  assert.equal(detectUploadKind('export.json'), 'checkpoint')
  assert.equal(detectUploadKind('techsupport.zip'), 'tsf')
  assert.equal(detectUploadKind('techsupport.tgz'), 'tsf')
  assert.equal(detectUploadKind('techsupport.tar.gz'), 'tsf')
  assert.equal(detectUploadKind('archive.7z'), 'unknown')
})

test('QuickSearchModal renders a native dialog with a closed state when not open', async () => {
  const { QuickSearchModal } = await vite.load('/src/features/report/QuickSearchModal.tsx')
  const closedHtml = renderToStaticMarkup(createElement(QuickSearchModal, {
    open: false,
    onClose() { },
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
  }))
  assert.match(closedHtml, /<dialog class="fw-qs-dialog\b/)
  assert.doesNotMatch(closedHtml, /<dialog[^>]* open/)

  const openHtml = renderToStaticMarkup(createElement(QuickSearchModal, {
    open: true,
    onClose() { },
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
  }))
  assert.match(openHtml, /<dialog/)
  assert.doesNotMatch(openHtml, /aria-modal/)
  assert.match(openHtml, /class="fw-qs-dialog\b/)
  assert.match(openHtml, /Global Quick Search/)
})

test('QuickSearchModal opens once, handles native dismiss and backdrop, and restores a connected trigger', async () => {
  const harness = createHookHarness()
  const dialog = { open: false, shows: 0, closes: 0, removeAttribute() {}, showModal() { this.open = true; this.shows += 1 }, close() { this.open = false; this.closes += 1 } }
  const document = { activeElement: null }
  class FakeHTMLElement { constructor() { this.isConnected = true; this.focuses = 0 } focus() { this.focuses += 1; document.activeElement = this } }
  const trigger = new FakeHTMLElement()
  const input = { focusCount: 0, focus() { this.focusCount += 1; document.activeElement = this } }
  const originalDocument = globalThis.document
  const originalHTMLElement = globalThis.HTMLElement
  globalThis.document = document
  globalThis.HTMLElement = FakeHTMLElement
  let refIndex = 0
  const hooks = { ...harness.hooks, useRef(value) {
    const stored = harness.hooks.useRef(value)
    const index = refIndex++
    return index === 0 ? { current: input } : index === 1 ? { current: dialog } : stored
  } }
  const closes = []
  const component = loadCjs('../src/features/report/QuickSearchModal.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../storage/workspaceTypes': {},
    './WhereUsedPanel': { WhereUsedSearchContent: 'WhereUsedSearchContent' },
    '../../utils/dialogTransitions': { closeDialogWithTransition(target) { target.close(); return Promise.resolve() } },
    './QuickSearchModal.css': {},
  }).QuickSearchModal
  const props = (open, onClose = () => closes.push('first')) => ({ open, onClose, vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' } })
  const render = (open, callback) => { refIndex = 0; harness.resetCursor(); const tree = nodes(component(props(open, callback))); harness.flushEffects(); return tree }
  try {
    document.activeElement = trigger
    let tree = render(true)
    assert.equal(dialog.shows, 1)
    assert.equal(input.focusCount, 1)
    tree = render(true, () => closes.push('latest'))
    assert.equal(input.focusCount, 1, 'parent rerenders do not steal focus')
    const dialogNode = tree.find((node) => node.type === 'dialog')
    let prevented = false
    dialogNode.props.onCancel({ preventDefault() { prevented = true } })
    dialogNode.props.onClick({ target: dialog, currentTarget: dialog })
    assert.equal(prevented, true)
    assert.deepEqual(closes, ['latest', 'latest'])
    render(false)
    await Promise.resolve()
    assert.equal(dialog.closes, 1)
    assert.equal(document.activeElement, trigger)
    render(true)
    assert.equal(dialog.shows, 2)
    assert.equal(input.focusCount, 2)
  } finally {
    globalThis.document = originalDocument
    globalThis.HTMLElement = originalHTMLElement
  }
})

test('PageHeader renders slim topbar actions and omits ZoomControl and ThemeColorPicker', async () => {
  const { PageHeader } = await vite.load('/src/components/layout/PageHeader.tsx')
  const html = renderToStaticMarkup(createElement(PageHeader, {
    page: { title: 'Firewall Migration Tool', description: '' },
    theme: 'light',
    onToggleTheme() { },
    workspaceMeta: {
      vendorLabel: 'FortiGate FortiOS',
      filename: 'edge.conf',
      activeSection: 'Overview',
    },
    workspaceActions: {
      canSearch: true,
      excelProfile: 'fast',
      exporting: false,
      onOpenSearch() { },
      onExcelProfileChange() { },
      onExportExcel() { },
    },
  }))
  assert.ok(!html.includes('FortiGate FortiOS'))
  assert.ok(html.includes('Overview'))
  assert.match(html, /<span class="fw-workspace-file" title="edge\.conf">/)
  assert.match(html, /<span class="fw-workspace-file-name">edge\.conf<\/span>/)
  assert.ok(html.includes('Ctrl+K'))
  assert.ok(!html.includes('Audit Report'))
  assert.ok(html.includes('>Excel<'))
  assert.ok(html.includes('FAST'))
  assert.ok(html.includes('FULL'))
  assert.ok(!html.includes('color-picker-toggle'))
  assert.ok(!html.includes('zoom-control'))
  assert.ok(!html.includes('sidebar-collapse-toggle'))
  assert.ok(!html.includes('Collapse sidebar'))

  const landingHtml = renderToStaticMarkup(createElement(PageHeader, {
    page: { title: 'Read Config', description: '' },
    hasSidebar: true,
    workspaceMeta: null,
    workspaceActions: null,
  }))
  assert.ok(!landingHtml.includes('color-picker-toggle'))
  assert.ok(!landingHtml.includes('theme-toggle'))
  assert.match(landingHtml, /<h1 class="fw-crumb-section">Read Config<\/h1>/)
  assert.ok(!landingHtml.includes('fw-workspace-bar-empty'))
})

test('AppLayout renders a closed, labelled workspace confirmation with Cancel first', async () => {
  const { AppLayout } = await vite.load('/src/components/layout/AppLayout.tsx')
  const html = renderToStaticMarkup(createElement(AppLayout, {
    page: { title: 'Firewall Migration Tool', description: '' },
    theme: 'light',
    onNewWorkspace() { },
    onToggleTheme() { },
    resetting: false,
    workspaceMeta: { vendorLabel: 'FortiGate', filename: 'edge.conf' },
  }))

  assert.match(html, /aria-haspopup="dialog"/)
  const [dialog] = html.match(/<dialog\b[^>]*>[\s\S]*?<\/dialog>/) ?? []
  assert.ok(dialog)
  assert.doesNotMatch(dialog, /<dialog[^>]*\sopen\b/)
  assert.match(dialog, /aria-labelledby="workspace-reset-title" aria-describedby="workspace-reset-description"/)
  assert.match(dialog, /<button[^>]*>Cancel<\/button><button[^>]*>Load new config<\/button>/)
})

test('Sidebar renders unified monochrome section navigation and hides zero-record sections', async () => {
  const { Sidebar } = await vite.load('/src/components/layout/Sidebar.tsx')
  const html = renderToStaticMarkup(createElement(Sidebar, {
    collapsed: false,
    onToggleCollapse() { },
    onNewWorkspace() { },
    theme: 'light',
    onToggleTheme() { },
    workspaceMeta: {
      vendorLabel: 'Palo Alto PAN-OS',
      filename: 'pa.xml',
      activeSection: 'Overview',
      reportSections: [
        { label: 'Overview', count: null },
        { label: 'Policies & NAT', count: 12 },
        { label: 'WiFi & Switch', count: 0 },
        { label: 'Additional sections', count: 0 },
        { label: 'Diagnostics & Coverage', count: 13856, group: 'debug' },
        { label: 'Convert / Migrate', count: null, group: 'migration' },
      ],
    },
  }))
  assert.ok(html.includes('aria-label="Firewall Tool home"'))
  assert.match(html, /class="brand" href="\/" aria-label="Firewall Tool home"/)
  assert.ok(html.includes('>Firewall Tool</span>'))
  assert.ok(!html.includes('>MIGRATION TOOL<'))
  assert.ok(html.includes('Load new config'))
  assert.ok(html.includes('Policies &amp; NAT'))
  assert.ok(!html.includes('WiFi &amp; Switch'))
  assert.ok(!html.includes('Additional sections'))
  assert.ok(!html.includes('>OTHER<'))
  assert.ok(!html.includes('>PARSER / DEBUG<'))
  assert.ok(!html.includes('>MIGRATION<'))
  assert.ok(html.includes('Diagnostics &amp; Coverage'))
  assert.ok(html.includes('Convert / Migrate'))
  assert.ok(!html.includes('13,856'))
  assert.ok(!html.includes('fw-mode-selector'))
  assert.ok(!html.includes('📊'))
  assert.ok(html.includes('color-picker-toggle'))
  assert.ok(html.includes('theme-toggle'))
  assert.ok(html.indexOf('color-picker-toggle') < html.indexOf('zoom-control'))
  assert.ok(html.indexOf('theme-toggle') < html.indexOf('zoom-control'))
  assert.ok(html.includes('zoom-control'))
  assert.ok(html.includes('100%'))
  assert.ok(html.includes('aria-label="Collapse sidebar"'))
  assert.ok(html.includes('aria-expanded="true"'))

  const collapsedHtml = renderToStaticMarkup(createElement(Sidebar, {
    collapsed: true,
    onToggleCollapse() { },
    onNewWorkspace() { },
    theme: 'light',
    onToggleTheme() { },
    workspaceMeta: {
      vendorLabel: 'Palo Alto PAN-OS',
      filename: 'pa.xml',
      activeSection: 'Overview',
    },
  }))
  assert.ok(!collapsedHtml.includes('color-picker-toggle'))
  assert.ok(!collapsedHtml.includes('theme-toggle'))
  assert.ok(!collapsedHtml.includes('zoom-control'))
  assert.ok(collapsedHtml.includes('aria-label="Expand sidebar"'))
  assert.ok(collapsedHtml.includes('aria-expanded="false"'))
})

test('PageHeader renders AI Assistant topbar button and ConfigChatWidget hides floating FAB when hideFloatingTrigger is set', async () => {
  const { PageHeader } = await vite.load('/src/components/layout/PageHeader.tsx')
  const { ConfigChatWidget } = await vite.load('/src/features/chat/ConfigChatWidget.tsx')
  const headerHtml = renderToStaticMarkup(createElement(PageHeader, {
    page: { title: 'Firewall Migration Tool', description: '' },
    theme: 'light',
    onToggleTheme() { },
    workspaceMeta: { vendorLabel: 'FortiGate', filename: 'fw.conf', activeSection: 'Overview' },
    workspaceActions: {
      canSearch: false,
      excelProfile: 'fast',
      exporting: false,
      chatOpen: false,
      onToggleChat() { },
      onOpenSearch() { },
      onExcelProfileChange() { },
      onExportExcel() { },
    },
  }))
  assert.match(headerHtml, /<h1 class="fw-crumb-section">Overview<\/h1>/)
  assert.ok(headerHtml.includes('>Ask AI<'))

  const chatHtml = renderToStaticMarkup(createElement(ConfigChatWidget, {
    vendor: 'FortiGate',
    filename: 'fw.conf',
    preview: { vendor: 'fortigate', sections: {} },
    hideFloatingTrigger: true,
    open: false,
  }))
  assert.ok(!chatHtml.includes('id="fw-chat-fab"'))
})

test('Sidebar renders pre-upload Workspace Mode navigation when workspaceMeta is null', async () => {
  const { Sidebar } = await vite.load('/src/components/layout/Sidebar.tsx')
  const publicHtml = renderToStaticMarkup(createElement(Sidebar, {
    collapsed: false,
    workspaceMeta: null,
    activeMode: 'report',
    onSelectMode() { },
    liveDeviceAccess: false,
  }))
  assert.ok(publicHtml.includes('Workspace Mode'))
  assert.doesNotMatch(publicHtml, /aria-label="\d+\. (?:Read Config|Live Collect|Convert Config|Sanitize Config|Portable CLI)"/)
  assert.ok(publicHtml.includes('aria-label="Read Config"'))
  assert.ok(publicHtml.includes('aria-label="Live Collect"'))
  assert.ok(publicHtml.includes('aria-label="Convert Config"'))
  assert.ok(publicHtml.includes('aria-label="Sanitize Config"'))
  assert.ok(publicHtml.includes('aria-label="Portable CLI"'))
  assert.ok(publicHtml.includes('Local'))

  const localHtml = renderToStaticMarkup(createElement(Sidebar, {
    collapsed: false,
    workspaceMeta: null,
    activeMode: 'collect',
    onSelectMode() { },
    liveDeviceAccess: true,
  }))
  assert.ok(!localHtml.includes('Local mode only'))

  const reportHtml = renderToStaticMarkup(createElement(Sidebar, {
    collapsed: false,
    workspaceMeta: { vendorLabel: 'FortiGate', filename: 'fw.conf', reportSections: [
      { label: 'Overview', count: 1 },
      { label: 'Portable CLI', count: 0 },
    ] },
    onSelectReportSection() { },
  }))
  assert.ok(reportHtml.includes('Overview'))
  assert.ok(!reportHtml.includes('Portable CLI'))
})


test('AppLayout uses the sidebar mode labels as shared landing page headings', async () => {
  const { AppLayout } = await vite.load('/src/components/layout/AppLayout.tsx')
  for (const [activeMode, label] of [
    ['report', 'Read Config'],
    ['collect', 'Live Collect'],
    ['migration', 'Convert Config'],
    ['sanitize', 'Sanitize Config'],
    ['portable_cli', 'Portable CLI'],
  ]) {
    const html = renderToStaticMarkup(createElement(AppLayout, {
      page: { title: 'Firewall Migration Tool', description: '' },
      theme: 'light', resetting: false, activeMode, workspaceMeta: null,
      onNewWorkspace() {}, onToggleTheme() {}, onSelectMode() {},
    }))
    assert.ok(html.includes(`<h1 class="fw-crumb-section">${label}</h1>`))
    assert.equal((html.match(/<h1\b/g) ?? []).length, 1)
    assert.ok(!html.includes('fw-workspace-bar-empty'))
  }
})


test('workspace color picker uses a closed native dialog and accessible actions', async () => {
  const { ThemeColorPicker } = await vite.load('/src/components/layout/ThemeColorPicker.tsx')
  const html = renderToStaticMarkup(createElement(ThemeColorPicker, { theme: 'dark' }))
  assert.match(html, /aria-haspopup="dialog"/)
  assert.match(html, /aria-expanded="false"/)
  assert.match(html, /<dialog[^>]*class="color-picker-panel"/)
  assert.doesNotMatch(html, /<dialog[^>]*\sopen(?:\s|=|>)/)
  assert.match(html, /Workspace color/)
  assert.match(html, /Close color picker/)
  assert.match(html, /Reset palette/)
  assert.match(html, />Done<\/button>/)
  assert.doesNotMatch(html, /<details/)
})


test('workspace mode navigation uses comfortable spacing without changing report density', async () => {
  const { Sidebar } = await vite.load('/src/components/layout/Sidebar.tsx')
  const modes = renderToStaticMarkup(createElement(Sidebar, { onSelectMode() {} }))
  assert.match(modes, /class="fw-nav-list fw-nav-list-modes"[^>]*aria-label="Workspace mode navigation"/)
  const report = renderToStaticMarkup(createElement(Sidebar, {
    onSelectMode() {},
    workspaceMeta: { vendorLabel: 'FortiGate', filename: 'test.conf', reportSections: [{ label: 'Objects', count: 1 }] },
  }))
  assert.doesNotMatch(report, /fw-nav-list-modes/)
  assert.match(report, /aria-label="Report sections navigation"/)
  const css = readFileSync(new URL('../../../src/components/layout/AppShell.css', import.meta.url), 'utf8')
  assert.match(css, /\.fw-nav-list-modes \{[^}]*gap: 4px/)
  assert.match(css, /\.fw-nav-list-modes \.fw-nav-btn \{[^}]*min-height: 38px;[^}]*padding: 8px var\(--space-3\);[^}]*font-size: 13px/)
  assert.match(css, /\.fw-nav-list-modes \.fw-nav-svg \{[^}]*width: 16px;[^}]*height: 16px/)
  assert.match(css, /\.fw-nav-btn \{[^}]*min-height: var\(--control-height-compact\)/)
})

test('PageHeader exposes Ask AI without source metadata or Excel actions', async () => {
  const { PageHeader } = await vite.load('/src/components/layout/PageHeader.tsx')
  const html = renderToStaticMarkup(createElement(PageHeader, {
    page: { title: 'Portable CLI', description: '' }, hasSidebar: true,
    workspaceActions: { canSearch: false, canExport: false, excelProfile: 'fast', exporting: false,
      onToggleChat() {}, onOpenSearch() {}, onExcelProfileChange() {}, onExportExcel() {} },
  }))
  assert.ok(html.includes('>Ask AI<'))
  assert.ok(!html.includes('Excel export profile'))
})


test('Ask AI header reflects processing and unread without disabling reopening', async () => {
  const { PageHeader } = await vite.load('/src/components/layout/PageHeader.tsx')
  for (const [chatStatus, marker] of [['processing', 'fw-ai-status-spinner'], ['unread', 'fw-ai-status-dot']]) {
    const html = renderToStaticMarkup(createElement(PageHeader, {
      page: { title: 'Read Config', description: '' }, hasSidebar: true,
      workspaceActions: { canSearch: false, canExport: false, excelProfile: 'fast', exporting: false,
        chatOpen: false, chatStatus, onToggleChat() {}, onOpenSearch() {}, onExcelProfileChange() {}, onExportExcel() {} },
    }))
    assert.ok(html.includes(marker))
    assert.ok(html.includes('>Ask AI<'))
    assert.ok(!html.includes('disabled=""'))
  }
})

test('mobile drawer reuses the sidebar header and icon toggle', async () => {
  const { Sidebar } = await vite.load('/src/components/layout/Sidebar.tsx')
  const html = renderToStaticMarkup(createElement(Sidebar, { mobileOpen: true, onClose() {}, onToggleCollapse() {}, onSelectMode() {} }))
  const drawer = html.slice(html.indexOf('class="sidebar-mobile-drawer"'))
  assert.match(drawer, /aria-label="Close navigation menu"/)
  assert.match(drawer, /Firewall Tool<\/span>[\s\S]*?aria-label="Close navigation menu"/)
  assert.doesNotMatch(drawer, /sidebar-mobile-close|>Close<\/button>/)
  const css = readFileSync(new URL('../../../src/components/layout/AppShell.css', import.meta.url), 'utf8')
  assert.match(css, /--header-control-height: 44px/)
  for (const selector of ['sidebar-toggle', 'fw-topbar-btn', 'fw-topbar-profile-select']) {
    const rule = css.match(new RegExp('\\.page-header\\.fw-workspace-bar \\.' + selector + ' \\{([^}]+)\\}'))
    assert.ok(rule, selector)
    assert.match(rule[1], /height: var\(--header-control-height\)/)
  }
})
