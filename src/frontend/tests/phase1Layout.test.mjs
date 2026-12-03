import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { detectUploadKind } from '../src/features/source/autoDetect.ts'
import { createSharedVite } from './testHelpers.mjs'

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
  assert.equal(detectUploadKind('archive.tar.gz'), 'unknown')
})

test('QuickSearchModal renders top-right dialog when open and nothing when closed', async () => {
  const { QuickSearchModal } = await vite.load('/src/features/report/QuickSearchModal.tsx')
  const closedHtml = renderToStaticMarkup(createElement(QuickSearchModal, {
    open: false,
    onClose() { },
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
  }))
  assert.equal(closedHtml, '')

  const openHtml = renderToStaticMarkup(createElement(QuickSearchModal, {
    open: true,
    onClose() { },
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
  }))
  assert.match(openHtml, /role="dialog"/)
  assert.match(openHtml, /aria-modal="true"/)
  assert.match(openHtml, /class="fw-qs-dialog"/)
  assert.match(openHtml, /Global Quick Search/)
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
  assert.ok(html.includes('FortiGate FortiOS'))
  assert.ok(html.includes('edge.conf'))
  assert.ok(html.includes('Ctrl+K'))
  assert.ok(!html.includes('Audit Report'))
  assert.ok(html.includes('Export to Excel'))
  assert.ok(html.includes('FAST'))
  assert.ok(html.includes('FULL'))
  assert.ok(!html.includes('color-picker-toggle'))
  assert.ok(!html.includes('zoom-control'))

  const landingHtml = renderToStaticMarkup(createElement(PageHeader, {
    page: { title: 'Firewall Migration Tool', description: '' },
    theme: 'light',
    onToggleTheme() { },
    workspaceMeta: null,
    workspaceActions: null,
  }))
  assert.ok(landingHtml.includes('color-picker-toggle'))
})

test('Sidebar renders monochrome section navigation, hides zero-record sections, and puts Diagnostics under PARSER / DEBUG', async () => {
  const { Sidebar } = await vite.load('/src/components/layout/Sidebar.tsx')
  const html = renderToStaticMarkup(createElement(Sidebar, {
    collapsed: false,
    onNewWorkspace() { },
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
      ],
    },
  }))
  assert.ok(html.includes('Load new config'))
  assert.ok(html.includes('Policies &amp; NAT'))
  assert.ok(!html.includes('WiFi &amp; Switch'))
  assert.ok(!html.includes('Additional sections'))
  assert.ok(html.includes('PARSER / DEBUG'))
  assert.ok(html.includes('Diagnostics &amp; Coverage'))
  assert.ok(!html.includes('13,856'))
  assert.ok(!html.includes('fw-mode-selector'))
  assert.ok(!html.includes('📊'))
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
  assert.ok(headerHtml.includes('AI Assistant'))

  const chatHtml = renderToStaticMarkup(createElement(ConfigChatWidget, {
    vendor: 'FortiGate',
    filename: 'fw.conf',
    preview: { vendor: 'fortigate', sections: {} },
    hideFloatingTrigger: true,
    open: false,
  }))
  assert.ok(!chatHtml.includes('id="fw-chat-fab"'))
})
