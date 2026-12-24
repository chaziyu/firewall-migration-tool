import test from 'node:test'
import assert from 'node:assert/strict'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, loadCjs, nodes } from '../../support/testHelpers.mjs'

test('archive analysis sends the selected time window', async () => {
  const harness = createHookHarness()
  const calls = []
  const hook = loadCjs('../src/features/tsf/hooks/useTsfLogAnalyzer.ts', {
    react: harness.hooks,
    '../../../platform/desktop/files': {},
    '../tsfApi': {
      fetchTsfFileList: async () => ({ files: [] }),
      analyzeTsfLogFile: async (...args) => {
        calls.push(args)
        return { categories: [], levels: [] }
      },
    },
  }).useTsfLogAnalyzer
  const render = () => { harness.resetCursor(); return hook('session') }
  let state = render()
  state.setWindowStart('2026-12-04T12:00')
  state.setWindowEnd('2026-12-04T12:01')
  state = render()
  await state.handleAnalyze(null, 'tmp/cli/logs/show_log_system.txt')
  assert.deepEqual(calls[0], ['session', 'tmp/cli/logs/show_log_system.txt', {
    start: '2026-12-04T12:00', end: '2026-12-04T12:01',
  }])
})

test('analyzer labels window controls and opens archive source lines', () => {
  const harness = createHookHarness()
  const opened = []
  const analysis = {
    total_rows: 1, source_files: ['show_log_system.txt'], categories: ['System'], levels: ['high'],
    timeline_preview: [], raw_preview: [], coverage: {
      lines_read: 2, events_seen: 1, retained: 1, unknown_timestamps: 0, unknown_excluded: 0,
      outside_window: 0, first_timestamp: '', last_timestamp: '', reasons: [],
    },
  }
  const panel = loadCjs('../src/features/tsf/TsfLogAnalyzerPanel.tsx', {
    react: harness.hooks, 'react/jsx-runtime': jsxRuntime,
    '../source/FileUpload': { FileUpload: 'FileUpload' },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
    '../../components/common/AlertBox': { AlertBox: 'AlertBox' },
    '../../components/common/Button': { Button: 'Button' },
    '../../components/common/DataTable': { DataTable: 'DataTable' },
    '../../components/common/ErrorBanner': { ErrorBanner: 'ErrorBanner' },
    '../../components/templates/MetricGrid': { MetricGrid: 'MetricGrid' },
    '../../components/common/Toast': { Toast: 'Toast' },
    '../../components/templates/TabBar': { TabBar: 'TabBar' },
    '../report/presentation/columns': {},
    './hooks/useTsfLogAnalyzer': { useTsfLogAnalyzer: () => ({
      analysis, activeTab: 'timeline', tsfFiles: [], selectedTsfPath: 'show_log_system.txt',
      windowStart: '', windowEnd: '', selectedCategories: [], selectedLevels: [],
      effectiveCategories: [], effectiveFindings: [], effectiveGrouped: [], effectiveTraces: [],
      effectiveStages: [], effectiveCaptures: [], effectiveTunnels: [], effectiveChecks: [],
      effectiveConversations: [], traceEvents: [],
    }) },
  }).TsfLogAnalyzerPanel
  harness.resetCursor()
  const tree = nodes(panel({ sessionId: 'session', onOpenInExplorer: (...args) => opened.push(args) }))
  assert.equal(tree.filter(n => n.type === 'input' && n.props.type === 'datetime-local').length, 2)
  const table = tree.find(n => n.type === 'DataTable')
  const file = table.props.columns.find(c => c.key === 'File').renderCell({ File: 'show_log_system.txt', Line: 42 })
  file.props.onClick()
  assert.deepEqual(opened, [['show_log_system.txt', 42]])
})
