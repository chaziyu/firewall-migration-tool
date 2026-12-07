import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, createSharedVite, loadCjs, nodes } from './testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('TsfExplorer renders split-pane archive tree, indexing badge, and search controls', async () => {
  const { TsfExplorer } = await vite.load('/src/features/tsf/TsfExplorer.tsx')
  const html = renderToStaticMarkup(createElement(TsfExplorer, {
    session: {
      sessionId: '0123456789abcdef0123456789abcdef',
      filename: 'techsupport.zip',
      totalFiles: 42,
      skippedCount: 1,
    },
    initialRootTree: {
      success: true,
      path: '',
      dirs: ['opt', 'var'],
      files: [{ rel_path: 'README.txt', name: 'README.txt', size_bytes: 128, size_human: '128.0 B', is_text: true }],
    },
    initialStatus: {
      success: true,
      total_files: 42,
      content_ready: true,
      content_progress: 1,
      content_error: '',
    },
  }))
  assert.ok(html.includes('Archive Tree'))
  assert.ok(html.includes('README.txt'))
  assert.ok(html.includes('128.0 B'))
  assert.ok(html.includes('Indexed · 42 files'))
  assert.ok(html.includes('1 skipped'))
  assert.ok(html.includes('Filename'))
  assert.ok(html.includes('Content'))
})

test('TsfExplorer opens files, runs search, jumps to matching line, paginates, and downloads', async () => {
  const { hooks, resetCursor } = createHookHarness()
  const savedCalls = []
  const modExports = loadCjs('../src/features/tsf/TsfExplorer.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/Button': { Button: 'Button' },
    '../../components/common/ErrorBanner': { ErrorBanner: 'ErrorBanner' },
    '../../components/common/Toast': { Toast: 'Toast' },
    '../../components/common/tabKeyboard': { tabKeyboard: () => {} },
    './TsfEvidencePanel': { TsfEvidencePanel: 'TsfEvidencePanel' },
    './TsfHealthPanel': { TsfHealthPanel: 'TsfHealthPanel' },
    './TsfLogAnalyzerPanel': { TsfLogAnalyzerPanel: 'TsfLogAnalyzerPanel' },
    './TsfSmartSearchPanel': { TsfSmartSearchPanel: 'TsfSmartSearchPanel' },
    '../../utils/desktop': {
      saveBlobWithFallback: async (blob, filename) => {
        savedCalls.push({ size: blob.size, filename })
        return { status: 'downloaded', filename }
      },
    },
    './tsfApi': {
      fetchTsfTree: async () => ({ success: true, path: '', dirs: [], files: [] }),
      fetchTsfStatus: async () => ({ success: true, total_files: 2, content_ready: true, content_progress: 1, content_error: '' }),
      searchTsf: async (_sid, mode, q) => ({
        success: true,
        mode,
        results: [{ rel_path: 'var/log/mp-log.log', line_number: 510, line_text: `hit ${q}` }],
      }),
      fetchTsfFile: async (_sid, relPath, page, jumpLine) => ({
        success: true,
        rel_path: relPath,
        size_human: '12.0 KB',
        truncated: false,
        total_lines: 600,
        total_pages: 2,
        page: jumpLine === 510 ? 1 : page,
        lines: [[510, 'hit failover']],
      }),
      searchInsideTsfFile: async () => ({ success: true, rel_path: 'var/log/mp-log.log', matches: [] }),
      downloadTsfFile: async () => new Blob(['log data']),
    },
    './tsfLayout': {
      computeTsfSidebarWidth: () => 260,
    },
  })

  const props = {
    session: { sessionId: '0123456789abcdef0123456789abcdef', filename: 'tsf.zip', totalFiles: 2, skippedCount: 0 },
    initialRootTree: {
      success: true,
      path: '',
      dirs: [],
      files: [{ rel_path: 'var/log/mp-log.log', name: 'mp-log.log', size_bytes: 12288, size_human: '12.0 KB', is_text: true }],
    },
    initialStatus: { success: true, total_files: 2, content_ready: true, content_progress: 1, content_error: '' },
  }

  const renderTree = () => {
    resetCursor()
    return nodes(modExports.TsfExplorer(props))
  }

  let tree = renderTree()
  const searchInput = tree.find((n) => n.type === 'input')
  searchInput.props.onChange({ target: { value: 'failover' } })
  tree = renderTree()
  const searchBtn = tree.find((n) => n.type === 'Button' && n.props.children === 'Search')
  await searchBtn.props.onClick()
  tree = renderTree()

  const hitItem = tree.find((n) => n.type === 'button' && n.props.className === 'tsf-result-item')
  assert.ok(hitItem)
  await hitItem.props.onClick()
  tree = renderTree()

  const highlightRow = tree.find((n) => n.type === 'div' && String(n.props.className || '').includes('highlight'))
  assert.ok(highlightRow, 'jump_line row is highlighted')
  assert.ok(JSON.stringify(tree).includes('Page 2 of 2'))

  const downloadBtn = tree.find((n) => n.type === 'Button' && n.props.children === 'Download')
  await downloadBtn.props.onClick()
  assert.deepEqual(savedCalls, [{ size: 8, filename: 'mp-log.log' }])
})

test('computeTsfSidebarWidth expands with visible opened depth and caps at max width', async () => {
  const { computeTsfSidebarWidth } = await vite.load('/src/features/tsf/tsfLayout.ts')

  assert.equal(computeTsfSidebarWidth({}), 260)
  assert.equal(computeTsfSidebarWidth({ opt: true }), 284)
  assert.equal(computeTsfSidebarWidth({ opt: true, 'opt/pancfg': true, 'opt/pancfg/mgmt': true }), 332)
  // Collapsing parent directory ignores deeper stale expanded paths.
  assert.equal(computeTsfSidebarWidth({ opt: false, 'opt/pancfg': true, 'opt/pancfg/mgmt': true }), 260)
  // Very deep paths are capped at 440px.
  const deepExpanded = {}
  let prefix = ''
  for (let i = 1; i <= 10; i += 1) {
    prefix = prefix ? `${prefix}/d${i}` : `d${i}`
    deepExpanded[prefix] = true
  }
  assert.equal(computeTsfSidebarWidth(deepExpanded), 440)
})

test('Sidebar renders custom sidebarContent and applies depth width when expanded', async () => {
  const { Sidebar } = await vite.load('/src/components/layout/Sidebar.tsx')
  const customNode = createElement('div', { className: 'tsf-sidebar-tree' }, 'Archive Tree')

  const expandedHtml = renderToStaticMarkup(createElement(Sidebar, {
    collapsed: false,
    workspaceMeta: {
      vendorLabel: 'Palo Alto TSF',
      filename: 'techsupport.tgz',
      activeSection: 'TSF Explorer',
      reportSections: [{ label: 'TSF Explorer', count: 520 }],
    },
    sidebarContent: customNode,
    sidebarWidthPx: 332,
  }))
  assert.ok(expandedHtml.includes('Archive Tree'))
  assert.ok(expandedHtml.includes('min(332px, 38vw)'))
  assert.ok(!expandedHtml.includes('role="tablist"'))

  const collapsedHtml = renderToStaticMarkup(createElement(Sidebar, {
    collapsed: true,
    workspaceMeta: {
      vendorLabel: 'Palo Alto TSF',
      filename: 'techsupport.tgz',
      activeSection: 'TSF Explorer',
      reportSections: [{ label: 'TSF Explorer', count: 520 }],
    },
    sidebarContent: customNode,
    sidebarWidthPx: 332,
  }))
  assert.ok(!collapsedHtml.includes('Archive Tree'))
  assert.ok(!collapsedHtml.includes('min(332px, 38vw)'))
})

test('TSF Workbench subpanels render Smart Search, Health Check, Evidence Bundle, and Log Analyzer', async () => {
  const { TsfSmartSearchPanel } = await vite.load('/src/features/tsf/TsfSmartSearchPanel.tsx')
  const { TsfHealthPanel } = await vite.load('/src/features/tsf/TsfHealthPanel.tsx')
  const { TsfEvidencePanel } = await vite.load('/src/features/tsf/TsfEvidencePanel.tsx')
  const { TsfLogAnalyzerPanel } = await vite.load('/src/features/tsf/TsfLogAnalyzerPanel.tsx')

  const smartHtml = renderToStaticMarkup(createElement(TsfSmartSearchPanel, { sessionId: 'a'.repeat(32), onOpenInExplorer: () => {} }))
  assert.ok(smartHtml.includes('TSF Smart Search'))
  assert.ok(smartHtml.includes('Troubleshooting preset'))

  const healthHtml = renderToStaticMarkup(createElement(TsfHealthPanel, { sessionId: 'a'.repeat(32), onOpenInExplorer: () => {} }))
  assert.ok(healthHtml.includes('TSF Health Check'))

  const evHtml = renderToStaticMarkup(createElement(TsfEvidencePanel, { sessionId: 'a'.repeat(32), onOpenInExplorer: () => {} }))
  assert.ok(evHtml.includes('Evidence &amp; TAC Bundle'))
  assert.ok(evHtml.includes('TAC Evidence Bundle'))

  const logHtml = renderToStaticMarkup(createElement(TsfLogAnalyzerPanel, { sessionId: 'a'.repeat(32) }))
  assert.ok(logHtml.includes('Diagnostic Log Analyzer'))
  assert.ok(logHtml.includes('Select TSF file'))
})

test('DataTable falls back to row[col.key] when cellText is omitted, rendering TSF health/search columns cleanly', async () => {
  const { DataTable } = await vite.load('/src/components/common/DataTable.tsx')
  const html = renderToStaticMarkup(createElement(DataTable, {
    rows: [
      {
        Metric: 'Disk /opt/panrepo',
        Value: '86%',
        Status: 'Warning',
        Source: 'tmp/cli/show_system_disk-space.txt',
        Line: 5,
        Evidence: '/dev/sda1 86%',
      },
    ],
    columns: [
      { key: 'Metric', label: 'Metric' },
      { key: 'Value', label: 'Value' },
      { key: 'Status', label: 'Status' },
      { key: 'Source', label: 'Source' },
      { key: 'Line', label: 'Line' },
      { key: 'Evidence', label: 'Evidence' },
    ],
    rowKey: (row) => row.Metric,
  }))
  assert.ok(html.includes('Disk /opt/panrepo'))
  assert.ok(html.includes('86%'))
  assert.ok(html.includes('Warning'))
  assert.ok(html.includes('tmp/cli/show_system_disk-space.txt'))
  assert.ok(html.includes('>5<'))
  assert.ok(html.includes('/dev/sda1 86%'))
})
