import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, createSharedVite, loadCjs, nodes } from '../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('TabBar renders accessible tabs, counts, badges, and selected state', async () => {
  const { TabBar } = await vite.load('/src/components/templates/TabBar.tsx')
  const html = renderToStaticMarkup(createElement(TabBar, {
    ariaLabel: 'Report views',
    compact: true,
    activeId: 'policies',
    onChange() { },
    tabs: [
      { id: 'overview', label: 'Overview' },
      { id: 'policies', label: 'Policies', count: 42 },
      { id: 'vpn', label: 'VPN', badge: 'BETA', disabled: true },
    ],
  }))

  assert.match(html, /role="tablist"/)
  assert.match(html, /aria-label="Report views"/)
  assert.match(html, /aria-selected="true"[^>]*><span>Policies<\/span>.*42/)
  assert.match(html, /disabled=""/)
  assert.match(html, /BETA/)
})

test('FilterToolbar renders search input, count summary, clear button, and slots', async () => {
  const { FilterToolbar } = await vite.load('/src/components/templates/FilterToolbar.tsx')
  const html = renderToStaticMarkup(createElement(FilterToolbar, {
    query: 'allow',
    onQueryChange() { },
    placeholder: 'Filter rules…',
    resultCount: 5,
    totalCount: 20,
    filters: createElement('span', null, 'Subtype filter'),
    actions: createElement('button', { type: 'button' }, 'Export CSV'),
  }))

  assert.match(html, /type="search"/)
  assert.match(html, /value="allow"/)
  assert.match(html, /aria-label="Clear filter"/)
  assert.match(html, /5 \/ 20/)
  assert.match(html, /Subtype filter/)
  assert.match(html, /Export CSV/)
})

test('MetricGrid renders static and interactive KPI cards with tones', async () => {
  const { MetricGrid } = await vite.load('/src/components/templates/MetricGrid.tsx')
  const html = renderToStaticMarkup(createElement(MetricGrid, {
    columns: 2,
    items: [
      { id: 'rules', label: 'Security Rules', value: 128, tone: 'info', onClick() { } },
      { id: 'issues', label: 'Warnings', value: 3, subtitle: 'Needs review', tone: 'warn' },
    ],
  }))

  assert.match(html, /<button type="button"/)
  assert.match(html, /Security Rules/)
  assert.match(html, /128/)
  assert.match(html, /Needs review/)
})

test('ExplorerTemplate renders metrics, filter toolbar, DataTable, and detail pane when selected', async () => {
  const { ExplorerTemplate } = await vite.load('/src/components/templates/ExplorerTemplate.tsx')
  const rows = [
    { name: 'Allow-HTTPS', action: 'accept' },
    { name: 'Deny-Telnet', action: 'deny' },
  ]
  const html = renderToStaticMarkup(createElement(ExplorerTemplate, {
    title: 'Firewall Policies',
    description: 'Inspect configured security rules.',
    metrics: [{ id: 'total', label: 'Total Rules', value: 2 }],
    rows,
    columns: [
      { key: 'name', label: 'Name' },
      { key: 'action', label: 'Action' },
    ],
    rowKey: (row) => row.name,
    selectedRow: rows[0],
    onSelectRow() { },
    renderDetail: (row) => createElement('div', null, `Selected: ${row.name}`),
  }))

  assert.match(html, /Firewall Policies/)
  assert.match(html, /Total Rules/)
  assert.match(html, /Allow-HTTPS/)
  assert.match(html, /Selected: Allow-HTTPS/)
  assert.match(html, /aria-label="Selected row details"/)
})

test('DataTable exposes semantic sorting, virtual row positions, and keyboard resize controls', async () => {
  const { DataTable } = await vite.load('/src/components/common/DataTable.tsx')
  const html = renderToStaticMarkup(createElement(DataTable, {
    rows: [{ name: 'port1', status: 'up' }],
    columns: [{ key: 'name', label: 'Name', widthPx: 120 }, { key: 'status', label: 'Status', sortable: false }],
    rowKey: (row) => row.name,
    resizable: true,
    sortCol: 'name',
    sortAsc: false,
    onSort() {},
  }))
  assert.match(html, /aria-rowcount="2"/)
  assert.match(html, /aria-rowindex="1"/)
  assert.match(html, /aria-rowindex="2"/)
  assert.match(html, /aria-sort="descending"/)
  assert.match(html, /aria-label="Sort by Name"/)
  assert.match(html, /role="separator"[^>]*aria-valuemin="48"[^>]*aria-valuemax="600"/)
  assert.doesNotMatch(html, /aria-sort="none"/)
  assert.match(html, /<th[^>]*>Status/)
})

test('DataTable header sorting and resize controls work by keyboard and pointer', () => {
  const { hooks, resetCursor } = createHookHarness()
  const useVirtualRows = loadCjs('../src/components/common/useVirtualRows.ts', {
    react: hooks,
  }).useVirtualRows
  const mod = loadCjs('../src/components/common/DataTable.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    './DataTable.module.css': { resizing: 'resizing' },
    './useVirtualRows': { useVirtualRows },
  })
  let sortCount = 0
  const render = () => {
    resetCursor()
    return nodes(mod.DataTable({ rows: [{ id: 1, name: 'row' }], columns: [{ key: 'name', label: 'Name', widthPx: 120 }], rowKey: (row) => row.id, resizable: true, onSort: () => { sortCount += 1 } }))
  }
  let tree = render()
  const sortButton = tree.find((node) => node.type === 'button' && node.props?.['aria-description'] === 'Sortable')
  assert.ok(sortButton, JSON.stringify(tree.filter((node) => node.type === 'button').map((node) => node.props)))
  sortButton.props.onClick()
  assert.equal(sortCount, 1)
  let resize = tree.find((node) => node.props?.role === 'separator')
  resize.props.onKeyDown({ key: 'ArrowRight', shiftKey: false, preventDefault() {} })
  tree = render()
  resize = tree.find((node) => node.props?.role === 'separator')
  assert.equal(resize.props['aria-valuenow'], 128)
  const listeners = new Map()
  const dragClasses = new Set()
  const handle = {
    ownerDocument: { documentElement: { classList: {
      add: (name) => dragClasses.add(name), remove: (name) => dragClasses.delete(name),
    } } },
    setPointerCapture() {}, hasPointerCapture: () => false, releasePointerCapture() {},
    addEventListener: (name, callback) => listeners.set(name, callback),
    removeEventListener: (name) => listeners.delete(name),
    closest: () => ({ getBoundingClientRect: () => ({ width: 128 }) }),
  }
  const drag = { currentTarget: handle, button: 0, pointerId: 5, clientX: 100, preventDefault() {}, stopPropagation() {} }
  resize.props.onPointerDown(drag)
  assert.ok(dragClasses.has('resizing'))
  listeners.get('pointermove')({ pointerId: 5, clientX: 140 })
  tree = render()
  resize = tree.find((node) => node.props?.role === 'separator')
  assert.equal(resize.props['aria-valuenow'], 168)
  listeners.get('pointercancel')()
  assert.equal(listeners.size, 0)
  assert.equal(dragClasses.size, 0)
  for (const end of ['pointerup', 'lostpointercapture']) {
    resize.props.onPointerDown(drag)
    listeners.get(end)()
    assert.equal(dragClasses.size, 0)
  }
})

test('ToolRunnerTemplate handles loading, error, and result states', async () => {
  const { ToolRunnerTemplate } = await vite.load('/src/components/templates/ToolRunnerTemplate.tsx')

  const loadingHtml = renderToStaticMarkup(createElement(ToolRunnerTemplate, {
    title: 'Policy Lookup',
    inputPanel: createElement('form', null, 'Inputs'),
    loading: true,
    loadingLabel: 'Evaluating match…',
  }))
  assert.match(loadingHtml, /Evaluating match…/)

  const errorHtml = renderToStaticMarkup(createElement(ToolRunnerTemplate, {
    title: 'Policy Lookup',
    inputPanel: createElement('form', null, 'Inputs'),
    error: 'Invalid source IP',
  }))
  assert.match(errorHtml, /role="alert"/)
  assert.match(errorHtml, /Invalid source IP/)

  const resultHtml = renderToStaticMarkup(createElement(ToolRunnerTemplate, {
    title: 'Policy Lookup',
    description: 'Simulate policy match order.',
    layout: 'split',
    inputPanel: createElement('form', null, 'Inputs'),
    resultPanel: createElement('div', null, 'Matched rule #1'),
  }))
  assert.match(resultHtml, /Matched rule #1/)

  const hiddenEmptyHtml = renderToStaticMarkup(createElement(ToolRunnerTemplate, {
    title: 'Policy Lookup',
    inputPanel: createElement('form', null, 'Inputs'),
    hideEmptyResult: true,
  }))
  assert.doesNotMatch(hiddenEmptyHtml, /Run the tool to view results\./)
})

test('StepWorkflowTemplate renders stepper states, current step, and step content', async () => {
  const { StepWorkflowTemplate } = await vite.load('/src/components/templates/StepWorkflowTemplate.tsx')
  const html = renderToStaticMarkup(createElement(StepWorkflowTemplate, {
    title: 'Convert Configuration',
    description: 'Three-step migration pipeline.',
    activeStepId: 'review',
    onSelectStep() { },
    steps: [
      { id: 'target', label: 'Select Target', status: 'done' },
      { id: 'review', label: 'Review Mappings', status: 'active' },
      { id: 'export', label: 'Export Artifact', disabled: true },
    ],
    actions: createElement('button', { type: 'button' }, 'Reset'),
    children: createElement('div', null, 'Mapping editor body'),
  }))

  assert.match(html, /aria-label="Workflow steps"/)
  assert.match(html, /aria-current="step"/)
  assert.match(html, /✓/)
  assert.match(html, /Mapping editor body/)
  assert.match(html, /Reset/)
})


test('DataTable defaults to four-line limited wrapping and keeps full text in its title', async () => {
  const { DataTable } = await vite.load('/src/components/common/DataTable.tsx')
  const html = renderToStaticMarkup(createElement(DataTable, {
    rows: [{ name: 'A long value for configuration evidence' }],
    columns: [{ key: 'name', label: 'Name' }],
    rowKey: row => row.name,
  }))
  assert.match(html, /data-limited-wrap="true"/)
  assert.doesNotMatch(html, /--data-row-height:/)
  assert.match(html, /data-cell-frame="true"/)
  assert.match(html, /title="A long value for configuration evidence"/)
})


test('DataTable renders a filtered count outside its scroll region', async () => {
  const { DataTable } = await vite.load('/src/components/common/DataTable.tsx')
  const html = renderToStaticMarkup(createElement(DataTable, {
    rows: [{ name: 'LAN' }], columns: [{ key: 'name', label: 'Name' }],
    rowKey: row => row.name, totalCount: 12,
  }))
  assert.match(html, /<\/table><\/div><div[^>]*role="status">1 of 12 rows/)
})


test('fixed-height virtual rows retain correct spacers and skip unchanged ranges', () => {
  const harness = createHookHarness()
  const { useVirtualRows } = loadCjs('../src/components/common/useVirtualRows.ts', { react: harness.hooks })
  const rows = Array.from({ length: 50000 }, (_, i) => i)
  harness.resetCursor()
  const initial = useVirtualRows(rows, 35, 50, 8, 'fixed')
  assert.equal(initial.startIndex, 0)
  assert.equal(initial.topSpacerHeight, 0)
  assert.equal(initial.visibleRows.length, 26)
  assert.equal(initial.bottomSpacerHeight, (50000 - 26) * 35)
  harness.clearPending()
  initial.onScroll({ currentTarget: { scrollTop: 1, clientHeight: 600 } })
  assert.equal(harness.isPending(), false)
  initial.onScroll({ currentTarget: { scrollTop: 3500, clientHeight: 600 } })
  harness.resetCursor()
  const scrolled = useVirtualRows(rows, 35, 50, 8, 'fixed')
  assert.equal(scrolled.startIndex, 92)
  assert.equal(scrolled.topSpacerHeight, 3220)
  assert.equal(scrolled.visibleRows.length, 34)
  assert.equal(scrolled.bottomSpacerHeight, (50000 - 126) * 35)
  assert.equal(scrolled.topSpacerHeight + scrolled.visibleRows.length * 35 + scrolled.bottomSpacerHeight, 50000 * 35)
  harness.clearPending()
  scrolled.onScroll({ currentTarget: { scrollTop: 3501, clientHeight: 600 } })
  assert.equal(harness.isPending(), false)
})


test('DataTable identifies its module-owned table and scroll container', async () => {
  const { DataTable } = await vite.load('/src/components/common/DataTable.tsx')
  const html = renderToStaticMarkup(createElement(DataTable, {
    rows: [{ name: 'LAN' }], columns: [{ key: 'name', label: 'Name' }],
    rowKey: row => row.name, wrapClassName: 'report-table-wrap', tableClassName: 'report-table',
  }))
  assert.equal((html.match(/data-shared-table="true"/g) ?? []).length, 2)
})


test('virtual rows keep a full final viewport and invariant extent during rapid bottom scrolling', () => {
  const harness = createHookHarness()
  const { useVirtualRows } = loadCjs('../src/components/common/useVirtualRows.ts', { react: harness.hooks })
  const rows = Array.from({ length: 2645 }, (_, i) => i)
  const totalHeight = rows.length * 35
  const height = 600
  harness.resetCursor()
  let range = useVirtualRows(rows, 35, 50, 8, 'bottom')
  for (const scrollTop of [totalHeight - height - 35, totalHeight - height, totalHeight - height + 32, totalHeight + 100]) {
    range.onScroll({ currentTarget: { scrollTop, clientHeight: height } })
    harness.resetCursor()
    range = useVirtualRows(rows, 35, 50, 8, 'bottom')
    assert.equal(range.visibleRows.at(-1), rows.length - 1)
    assert.ok(range.visibleRows.length >= Math.ceil(height / 35))
    assert.equal(range.topSpacerHeight + range.visibleRows.length * 35 + range.bottomSpacerHeight, totalHeight)
    assert.equal(range.bottomSpacerHeight, 0)
  }
  harness.clearPending()
  range.onScroll({ currentTarget: { scrollTop: totalHeight + 500, clientHeight: height } })
  assert.equal(harness.isPending(), false)
})


test('DataTable bounds every data cell, including interactive and custom identity renderers', async () => {
  const { DataTable } = await vite.load('/src/components/common/DataTable.tsx')
  for (const customIdentityCell of [false, true]) {
    const html = renderToStaticMarkup(createElement(DataTable, {
      rows: [{ name: 'LAN', status: 'disabled' }, { name: 'WAN', status: 'enabled' }],
      columns: [
        { key: 'name', label: 'Name', customIdentityCell,
          ...(customIdentityCell ? { renderCell: row => createElement('div', null, row.name) } : {}) },
        { key: 'status', label: 'Status', renderCell: row => createElement('span', { className: 'fw-badge' }, row.status) },
      ],
      rowKey: row => row.name,
      onRowClick() {},
    }))
    assert.equal((html.match(/data-cell-frame="true"/g) ?? []).length, 4)
    assert.equal((html.match(/data-limited-wrap="true"/g) ?? []).length, 4)
    assert.ok(html.includes('LAN'))
    assert.ok(html.includes('disabled'))
  }
})


test('large inventory ranges remain bounded through repeated scrolling', () => {
  const { useVirtualRows } = loadCjs('../src/components/common/useVirtualRows.ts', { react: createHookHarness().hooks })
  assert.equal(typeof useVirtualRows, 'function')
  for (const count of [1000, 5000, 7393, 10000, 50000]) {
    const harness = createHookHarness()
    const { useVirtualRows: useRows } = loadCjs('../src/components/common/useVirtualRows.ts', { react: harness.hooks })
    const rows = Array.from({ length: count }, (_, index) => index)
    harness.resetCursor()
    let result = useRows(rows, 35, 50, 8, 'inventory')
    for (const top of [0, count * 35 / 2, count * 35, 3500, 0]) {
      result.onScroll({ currentTarget: { scrollTop: top, clientHeight: 600 } })
      harness.resetCursor()
      result = useRows(rows, 35, 50, 8, 'inventory')
      assert.ok(result.visibleRows.length <= 35)
      assert.equal(result.topSpacerHeight + result.visibleRows.length * 35 + result.bottomSpacerHeight, count * 35)
    }
  }
})


test('virtual row measurements adjust spacer offsets while rendering a bounded window', () => {
  const oldObserver = globalThis.ResizeObserver
  const observers = []
  globalThis.ResizeObserver = class {
    constructor(callback) { this.callback = callback; observers.push(this) }
    observe(target) { this.target = target }
    disconnect() {}
  }
  try {
    const harness = createHookHarness()
    const { useVirtualRows } = loadCjs('../src/components/common/useVirtualRows.ts', { react: harness.hooks })
    const rows = Array.from({ length: 1000 }, (_, i) => i)
    const render = () => { harness.resetCursor(); return useVirtualRows(rows, 35, 50, 8, 'dataset', 'widths') }
    let view = render()
    const tallRow = { dataset: { virtualRow: '0' }, getBoundingClientRect: () => ({ height: 67 }) }
    const viewport = { clientHeight: 600, clientWidth: 800, scrollTop: 0, querySelectorAll: () => [tallRow] }
    view.wrapRef.current = viewport
    harness.flushEffects()
    const observer = observers.find(item => item.target === tallRow)
    assert.ok(observer)
    observer.callback([{ target: tallRow }])
    view = render()
    viewport.scrollTop = 3532
    view.onScroll({ currentTarget: viewport })
    view = render()
    assert.equal(view.startIndex, 92)
    assert.equal(view.topSpacerHeight, 92 * 35 + 32)
    assert.ok(view.visibleRows.length < 50)
    assert.equal(view.topSpacerHeight + view.visibleRows.length * 35 + view.bottomSpacerHeight, 1000 * 35 + 32)
  } finally {
    globalThis.ResizeObserver = oldObserver
  }
})
