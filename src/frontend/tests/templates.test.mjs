import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from './testHelpers.mjs'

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
