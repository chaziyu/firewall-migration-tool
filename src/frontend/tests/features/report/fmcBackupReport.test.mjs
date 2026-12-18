import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('FMC findings retain status, scope and CSV evidence in the shared report', async () => {
  const { reportSections, rowSubtypeId, subtypeFilterTabs } = await vite.load('/src/features/report/presentation/sectionGrouping.ts')
  const { defaultColumns } = await vite.load('/src/features/report/presentation/columns.ts')
  const { csvEscape } = await vite.load('/src/features/report/reportCsv.ts')
  const rows = [
    { source_name: 'group', source_id: 'id', source_field: 'members', reference: '=unsafe',
      status: 'UNRESOLVED', resolution_status: 'UNRESOLVED', resolution_label: 'Missing from source',
      resolution_reason: 'The backup may be incomplete.', domain_id: 'domain' },
    { source_name: 'rule', resolution_status: 'AMBIGUOUS' },
  ]
  assert.equal(rowSubtypeId('unresolved_references', rows[0], 'cisco_ftd'), 'UNRESOLVED')
  assert.deepEqual(subtypeFilterTabs('unresolved_references', rows, 'cisco_ftd').map(t => t.label),
    ['All', 'Missing from source', 'Ambiguous'])
  const columns = defaultColumns(rows, 'unresolved_references', 'cisco_ftd')
  for (const key of ['source_id', 'reference', 'status', 'resolution_reason', 'domain_id']) assert.ok(columns.includes(key))
  assert.equal(csvEscape(rows[0].reference), "'=unsafe")
  assert.equal(csvEscape('one,"two"'), '"one,""two"""')
  const groups = reportSections({ unresolved_references: rows, inspection_policies: [{}],
    archived_vpn_evidence: [{}], archived_ha_evidence: [{}], system_settings: [{}] }, {}, 'cisco_ftd')
  assert.deepEqual(groups.map(g => g.label), ['Diagnostics & Coverage', 'Security Profiles', 'VPN', 'System & Logs'])
})

test('FMC filter controls use keyboard-accessible buttons and shared tab navigation', async () => {
  const { TabBar } = await vite.load('/src/components/templates/TabBar.tsx')
  const { tabKeyboard } = await vite.load('/src/components/common/tabKeyboard.ts')
  const html = renderToStaticMarkup(createElement(TabBar, { selectionMode: 'filter',
    ariaLabel: 'Object type filters', activeId: 'all', onChange() {},
    tabs: [{ id: 'all', label: 'All' }, { id: 'UNRESOLVED', label: 'Missing from source' }] }))
  assert.match(html, /role="group" aria-label="Object type filters"/)
  assert.match(html, /<button[^>]*aria-pressed="false"/)
  const actions = []
  const tabs = [0, 1, 2].map(i => ({ focus() { actions.push('focus' + i) }, click() { actions.push('click' + i) } }))
  const target = { ownerDocument: { activeElement: tabs[0] }, querySelectorAll: () => tabs }
  tabKeyboard({ key: 'ArrowLeft', currentTarget: target, preventDefault() { actions.push('prevent') } })
  assert.deepEqual(actions, ['prevent', 'focus2', 'click2'])
})
