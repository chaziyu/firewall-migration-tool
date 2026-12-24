import test from 'node:test'
import assert from 'node:assert/strict'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, loadCjs, nodes } from '../../support/testHelpers.mjs'

test('event search applies filters on submit and exports all collected rows', async () => {
  const harness = createHookHarness()
  const requests = []
  const exports = []
  const opened = []
  const events = Array.from({ length: 120 }, (_, i) => ({
    File: 'show_log_system.txt', Line: i + 2, Text: `event ${i}`, Context: `context ${i}`,
    Timestamp: '2026-12-01 10:00:00', 'Level hint': 'high', 'Level source': 'verified',
  }))
  const investigationModule = loadCjs('../src/features/tsf/hooks/useTsfInvestigation.ts', { react: harness.hooks })
  const component = loadCjs('../src/features/tsf/TsfEvidencePanel.tsx', {
    react: harness.hooks, 'react/jsx-runtime': jsxRuntime,
    '../../components/common/AlertBox': { AlertBox: 'AlertBox' },
    '../../components/common/Button': { Button: 'Button' },
    '../../components/common/DataTable': { DataTable: 'DataTable' },
    '../../components/common/ErrorBanner': { ErrorBanner: 'ErrorBanner' },
    '../../components/common/Toast': { Toast: 'Toast' },
    '../../components/templates/TabBar': { TabBar: 'TabBar' },
    './hooks/useTsfInvestigation': investigationModule,
    '../../platform/desktop/files': {},
    '../report/presentation/columns': { downloadCsvRows: (...args) => exports.push(args) },
    './tsfApi': { searchTsfEvents: async (...args) => {
      requests.push(args)
      return { events, levels: ['high'], filters: {
        query: args[2], path_filter: args[1], ...args[3],
      }, stats: { files: 1, bytes: 1000, skipped: 0, long_lines: 0,
        limited: false, stop_reason: 'complete', max_results: 1000, max_bytes: 268435456 } }
    } },
  }).TsfEvidencePanel
  const render = () => {
    harness.resetCursor()
    const investigation = investigationModule.useTsfInvestigation()
    return nodes(component({ sessionId: 'synthetic', investigation, onOpenInExplorer: (...args) => opened.push(args) }))
  }
  let tree = render()
  tree.find(n => n.type === 'input' && n.props.type === 'datetime-local').props.onChange({ target: { value: '2026-12-01T10:00' } })
  tree.find(n => n.type === 'button' && n.props.children === 'Clear levels').props.onClick()
  tree = render()
  tree.find(n => n.type === 'button' && n.props.children === 'high').props.onClick()
  tree = render()
  tree.find(n => n.type === 'form').props.onSubmit({ preventDefault() {} })
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(requests[0][3], { from_ts: '2026-12-01T10:00', to_ts: '', levels: ['high'] })
  tree = render()
  const table = tree.find(n => n.type === 'DataTable')
  assert.equal(table.props.rows.length, 120)
  assert.equal(table.props.flowPageSize, 50)
  assert.ok(table.props.resetKey)
  const buttonText = n => Array.isArray(n.props.children) ? n.props.children.join('') : n.props.children
  tree.find(n => n.type === 'Button' && buttonText(n) === 'Export CSV (120)').props.onClick()
  assert.equal(exports[0][1], events)
  const detailButton = table.props.columns.find(c => c.key === 'Details').renderCell(events[0])
  detailButton.props.onClick({ currentTarget: { focus() {} } })
  tree = render()
  assert.ok(tree.some(n => n.type === 'pre' && n.props.children === 'context 0'))
  tree.find(n => n.type === 'Button' && buttonText(n) === 'Add to evidence').props.onClick()
  tree = render()
  assert.ok(tree.some(n => n.type === 'Button' && buttonText(n) === 'Remove from evidence'))
  tree.find(n => n.type === 'form').props.onSubmit({ preventDefault() {} })
  await new Promise(resolve => setImmediate(resolve))
  tree = render()
  tree.find(n => n.type === 'DataTable').props.columns.find(c => c.key === 'Details').renderCell(events[1]).props.onClick({ currentTarget: { focus() {} } })
  tree = render()
  tree.find(n => n.type === 'Button' && buttonText(n) === 'Add to evidence').props.onClick()
  tree = render()
  assert.ok(tree.some(n => n.type === 'Button' && Array.isArray(n.props.children) && n.props.children.join('') === 'Open source at line 3'))
  tree.find(n => n.type === 'Button' && buttonText(n) === 'Close details').props.onClick()
  tree = render()
  tree.find(n => n.type === 'DataTable').props.columns.find(c => c.key === 'Details').renderCell(events[0]).props.onClick({ currentTarget: { focus() {} } })
  tree = render()
  tree.find(n => n.type === 'Button' && buttonText(n) === 'Open source at line 2').props.onClick()
  assert.deepEqual(opened, [['show_log_system.txt', 2]])
  tree.find(n => n.type === 'Button' && n.props.children === 'Close details').props.onClick()
  assert.equal(render().some(n => n.type === 'pre'), false)
})
