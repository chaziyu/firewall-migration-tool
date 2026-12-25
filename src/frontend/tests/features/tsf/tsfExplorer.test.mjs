import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, createSharedVite, loadCjs, nodes } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

function loadTsfExplorer(hooks, desktopMock, tsfApiMock) {
  const { FilterToolbar } = loadCjs('../src/components/templates/FilterToolbar.tsx', {
    'react/jsx-runtime': jsxRuntime,
  })
  FilterToolbar.__tsfExpandable = true
  const baseMocks = {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/Button': { Button: 'Button' },
    '../../../components/common/Button': { Button: 'Button' },
    '../../components/common/ErrorBanner': { ErrorBanner: 'ErrorBanner' },
    '../../../components/common/ErrorBanner': { ErrorBanner: 'ErrorBanner' },
    '../../components/common/Toast': { Toast: 'Toast' },
    '../../../components/common/Toast': { Toast: 'Toast' },
    '../../components/templates/TabBar': { TabBar: 'TabBar' },
    '../../components/templates/FilterToolbar': { FilterToolbar },
    './hooks/useTsfInvestigation': { useTsfInvestigation: () => ({}) },
    './TsfEvidencePanel': { TsfEvidencePanel: 'TsfEvidencePanel' },
    './TsfConfigurationPanel': { TsfConfigurationPanel: 'TsfConfigurationPanel' },
    './TsfHealthPanel': { TsfHealthPanel: 'TsfHealthPanel' },
    './TsfOverviewPanel': { TsfOverviewPanel: 'TsfOverviewPanel' },
    './TsfTimelinePanel': { TsfTimelinePanel: 'TsfTimelinePanel', windowAround: () => ({ start: '', end: '' }) },
    './TsfScenarioPanel': { TsfScenarioPanel: 'TsfScenarioPanel' },
    './tsfTime': { windowAround: () => ({ start: '', end: '' }) },
    './TsfLogAnalyzerPanel': { TsfLogAnalyzerPanel: 'TsfLogAnalyzerPanel' },
    './TsfSmartSearchPanel': { TsfSmartSearchPanel: 'TsfSmartSearchPanel' },
    '../../platform/desktop/files': desktopMock,
    '../../../platform/desktop/files': desktopMock,
    './tsfApi': tsfApiMock,
    '../tsfApi': tsfApiMock,
    './tsfLayout': { computeTsfSidebarWidth: () => 260 },
    './TsfExplorer.css': {},
  }
  const useTsfExplorerMod = loadCjs('../src/features/tsf/hooks/useTsfExplorer.ts', {
    ...baseMocks, react: { ...hooks, useState: initial => hooks.useState(initial === 'overview' ? 'explorer' : initial) },
  })
  const TsfFileViewerMod = loadCjs('../src/features/tsf/components/TsfFileViewer.tsx', baseMocks)
  const explorer = loadCjs('../src/features/tsf/TsfExplorer.tsx', {
    ...baseMocks,
    './hooks/useTsfExplorer': useTsfExplorerMod,
    './components/TsfFileViewer': TsfFileViewerMod,
  }, { append: 'export { TsfExplorerSession }' })
  return { TsfExplorer: explorer.TsfExplorerSession }
}

test('TsfExplorer renders split-pane archive tree, indexing status, and search controls', async () => {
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
  assert.ok(html.includes('Device overview'))
  assert.ok(html.includes('Diagnostic sources'))
  assert.ok(!html.includes('fw-badge'), 'Archive metadata uses plain text')
  assert.ok(html.includes('File Explorer'))
})

test('TsfExplorer opens files, runs search, jumps to matching line, paginates, and downloads', async () => {
  const { hooks, resetCursor } = createHookHarness()
  const savedCalls = []
  let searchCalls = 0
  const modExports = loadTsfExplorer(
    hooks,
    {
      saveBlobWithFallback: async (blob, filename) => {
        savedCalls.push({ size: blob.size, filename })
        return { status: 'downloaded', filename }
      },
    },
    {
      fetchTsfTree: async () => ({ success: true, path: '', dirs: [], files: [] }),
      fetchTsfStatus: async () => ({ success: true, total_files: 2, content_ready: true, content_progress: 1, content_error: '' }),
      searchTsf: async (_sid, mode, q) => { searchCalls += 1; return ({
        success: true,
        mode,
        results: [{ rel_path: 'var/log/mp-log.log', line_number: 510, line_text: `hit ${q}` }],
      }) },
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
  )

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
  const activeSearchInput = tree.find((n) => n.type === 'input' && n.props['aria-label'] === 'Search TSF archive')
  activeSearchInput.props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: true, keyCode: 13 }, preventDefault() {} })
  assert.equal(searchCalls, 0, 'IME confirmation does not submit')
  activeSearchInput.props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: false, keyCode: 13 }, preventDefault() {} })
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(searchCalls, 1)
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

test('in-file TSF search pages all returned hits and keeps failures distinct from empty results', async () => {
  const { hooks, resetCursor } = createHookHarness()
  const apiCalls = []
  const matches = Array.from({ length: 200 }, (_, index) => ({ line_number: index + 1, line_text: `match ${index + 1}` }))
  const modExports = loadTsfExplorer(
    hooks,
    { saveBlobWithFallback: async () => ({ status: 'downloaded', filename: 'log.txt' }) },
    {
      fetchTsfTree: async () => ({ success: true, path: '', dirs: [], files: [] }),
      fetchTsfStatus: async () => ({ success: true, total_files: 1, content_ready: true, content_progress: 1, content_error: '' }),
      searchTsf: async () => ({ success: true, mode: 'filename', results: [] }),
      fetchTsfFile: async (_sid, relPath, page, jumpLine) => {
        apiCalls.push({ relPath, page, jumpLine })
        return { success: true, rel_path: relPath, size_human: '1 KB', truncated: false, total_lines: 200, total_pages: 1, page, lines: [[1, 'line']] }
      },
      searchInsideTsfFile: async (_sid, _path, query) => {
        if (query === 'bad') throw new Error('search unavailable')
        return { success: true, rel_path: 'logs/app.log', matches }
      },
      downloadTsfFile: async () => new Blob(),
    },
  )
  const props = {
    session: { sessionId: 'a'.repeat(32), filename: 'tsf.zip', totalFiles: 1, skippedCount: 0 },
    initialRootTree: { success: true, path: '', dirs: [], files: [{ rel_path: 'logs/app.log', name: 'app.log', size_bytes: 1024, size_human: '1 KB', is_text: true }] },
    initialStatus: { success: true, total_files: 1, content_ready: true, content_progress: 1, content_error: '' },
  }
  const render = () => { resetCursor(); return nodes(modExports.TsfExplorer(props)) }
  let tree = render()
  await tree.find((node) => String(node.props?.className || '').includes('tsf-tree-file')).props.onClick()
  tree = render()
  const findInput = () => tree.find((node) => node.type === 'input' && node.props['aria-label'] === 'Search inside open file')
  findInput().props.onChange({ target: { value: 'match' } })
  tree = render()
  await tree.find((node) => node.type === 'Button' && node.props.children === 'Find in file').props.onClick()
  tree = render()
  assert.equal(tree.filter((node) => node.props?.className === 'tsf-infile-hit').length, 50)
  assert.ok(JSON.stringify(tree).includes('Showing '))
  assert.ok(JSON.stringify(tree).includes('returned matches.'))
  assert.ok(JSON.stringify(tree).includes('limited to the first 200 matches'))
  await tree.find((node) => node.type === 'Button' && node.props.children === 'Show 50 more matches').props.onClick()
  tree = render()
  assert.equal(tree.filter((node) => node.props?.className === 'tsf-infile-hit').length, 100)
  await tree.find((node) => node.props?.className === 'tsf-infile-hit').props.onClick()
  assert.deepEqual(apiCalls.at(-1), { relPath: 'logs/app.log', page: 0, jumpLine: 1 })

  tree = render()
  findInput().props.onChange({ target: { value: 'bad' } })
  tree = render()
  await tree.find((node) => node.type === 'Button' && node.props.children === 'Find in file').props.onClick()
  tree = render()
  assert.ok(tree.some((node) => node.type === 'ErrorBanner' && node.props.message === 'search unavailable'))
  assert.ok(!tree.some((node) => node.props?.className === 'tsf-empty-state' && node.props.children === 'No matches found in this file.'))
})

test('TSF search ignores older responses and Clear invalidates a pending request', async () => {
  const { hooks, resetCursor } = createHookHarness()
  const requests = []
  const modExports = loadTsfExplorer(
    hooks,
    { saveBlobWithFallback: async () => ({ status: 'downloaded', filename: 'file' }) },
    {
      fetchTsfTree: async () => ({ success: true, path: '', dirs: [], files: [] }),
      fetchTsfStatus: async () => ({ success: true, total_files: 1, content_ready: true, content_progress: 1, content_error: '' }),
      searchTsf: (_sid, mode, query, signal) => new Promise((resolve) => requests.push({ mode, query, signal, resolve })),
      fetchTsfFile: async (_sid, relPath) => ({ success: true, rel_path: relPath, size_human: '1 KB', total_lines: 1, total_pages: 1, page: 0, lines: [[1, 'file line']] }),
      searchInsideTsfFile: async () => ({ success: true, rel_path: 'log.txt', matches: [] }),
      downloadTsfFile: async () => new Blob(),
    },
  )
  const props = {
    session: { sessionId: 'b'.repeat(32), filename: 'tsf.zip', totalFiles: 1, skippedCount: 0 },
    initialRootTree: { success: true, path: '', dirs: [], files: [{ rel_path: 'log.txt', name: 'log.txt', size_bytes: 10, size_human: '10 B', is_text: true }] },
    initialStatus: { success: true, total_files: 1, content_ready: true, content_progress: 1, content_error: '' },
  }
  const render = () => { resetCursor(); return nodes(modExports.TsfExplorer(props)) }
  const searchInput = (tree) => tree.find((node) => node.type === 'input' && node.props['aria-label'] === 'Search TSF archive')
  let tree = render()
  searchInput(tree).props.onChange({ target: { value: 'alpha' } })
  tree = render()
  searchInput(tree).props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: false, keyCode: 13 }, preventDefault() {} })
  tree = render()
  searchInput(tree).props.onChange({ target: { value: 'beta' } })
  tree = render()
  searchInput(tree).props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: false, keyCode: 13 }, preventDefault() {} })
  assert.equal(requests.length, 2)
  assert.equal(requests[0].signal.aborted, true)
  requests[1].resolve({ success: true, mode: 'filename', results: [{ rel_path: 'beta.txt' }] })
  await new Promise((resolve) => setImmediate(resolve))
  requests[0].resolve({ success: true, mode: 'filename', results: [{ rel_path: 'alpha.txt' }] })
  await new Promise((resolve) => setImmediate(resolve))
  tree = render()
  assert.ok(JSON.stringify(tree).includes('beta.txt'))
  assert.ok(!JSON.stringify(tree).includes('alpha.txt'))

  searchInput(tree).props.onChange({ target: { value: 'gamma' } })
  tree = render()
  searchInput(tree).props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: false, keyCode: 13 }, preventDefault() {} })
  tree = render()
  await tree.find((node) => node.type === 'Button' && node.props.children === 'Clear').props.onClick()
  requests[2].resolve({ success: true, mode: 'filename', results: [{ rel_path: 'gamma.txt' }] })
  await new Promise((resolve) => setImmediate(resolve))
  tree = render()
  assert.ok(!JSON.stringify(tree).includes('gamma.txt'))
  assert.ok(tree.some((node) => node.type === 'div' && node.props?.className === 'tsf-empty-state'))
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
  assert.ok(healthHtml.includes('Reading selected diagnostic files'))

  const evHtml = renderToStaticMarkup(createElement(TsfEvidencePanel, { investigation: { evidence: [], summary: '', setSummary() {}, toggleEvidence() {} }, sessionId: 'a'.repeat(32), onOpenInExplorer: () => {} }))
  assert.ok(evHtml.includes('aria-label="Evidence and TAC Bundle"'))
  assert.ok(evHtml.includes('TAC Evidence Bundle'))

  const logHtml = renderToStaticMarkup(createElement(TsfLogAnalyzerPanel, { sessionId: 'a'.repeat(32) }))
  assert.ok(logHtml.includes('aria-label="Diagnostic log workspace"'))
  assert.ok(logHtml.includes('From TSF archive'))
  assert.ok(logHtml.includes('Upload log'))
  assert.ok(logHtml.includes('Choose a file from TSF'))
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
