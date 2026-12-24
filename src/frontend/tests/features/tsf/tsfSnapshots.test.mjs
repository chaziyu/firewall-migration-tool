import test from 'node:test'
import assert from 'node:assert/strict'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, loadCjs, nodes } from '../../support/testHelpers.mjs'

test('captured tables navigate to source and disclose unsupported captures', () => {
  const harness = createHookHarness()
  const opened = []
  const downloads = []
  const component = loadCjs('../src/features/tsf/TsfSnapshotTables.tsx', {
    react: harness.hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/Button': { Button: 'Button' },
    '../../components/common/DataTable': { DataTable: 'DataTable' },
    '../report/presentation/columns': { downloadCsvRows: (...args) => downloads.push(args) },
  }).TsfSnapshotTables
  const groups = [
    {
      Kind: 'Routes', Command: 'show routing route', Columns: ['Destination'],
      Captures: 1, Sources: [{ Source: 'techsupport', Line: 2 }],
      Rows: [{ Fields: { Destination: '192.0.2.0/24' }, Source: 'techsupport', Line: 6, Capture: 1 }],
      Omitted: 0, Unparsed: 0,
    },
    {
      Kind: 'VPN flows', Command: 'show vpn flow', Columns: ['Name'],
      Captures: 1, Sources: [{ Source: 'techsupport', Line: 12 }],
      Rows: [], Omitted: 0, Unparsed: 0,
    },
  ]
  const render = () => {
    harness.resetCursor()
    return nodes(component({ groups, onOpenInExplorer: (...args) => opened.push(args) }))
  }
  let tree = render()
  const table = tree.find(n => n.type === 'DataTable')
  table.props.onRowClick(groups[0].Rows[0])
  assert.deepEqual(opened, [['techsupport', 6]])
  tree.find(n => n.type === 'Button' && n.props.children === 'Download CSV').props.onClick()
  assert.equal(downloads[0][1][0].Destination, '192.0.2.0/24')
  tree.find(n => n.type === 'select').props.onChange({ target: { value: 'VPN flows' } })
  tree = render()
  assert.equal(tree.some(n => n.type === 'DataTable'), false)
  tree.find(n => n.type === 'Button' && n.props.children === 'Open source').props.onClick()
  assert.deepEqual(opened[1], ['techsupport', 12])
})
