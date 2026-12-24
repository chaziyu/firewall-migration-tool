import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createHookHarness, createSharedVite, loadSourceReport, nodes } from '../../support/testHelpers.mjs'
import { fieldLabel, reportSections, defaultColumns, restoreColumnSelection, rowColumns, subtypeFilterTabs } from '../../../src/features/report/reportPresentation.ts'
import { navigationGroups } from '../../../src/features/report/securityProfiles/categories.ts'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('profile tabs restore the last More subsection, retain counts and hide empty categories', () => {
  const harness = createHookHarness()
  const { SourceReport } = loadSourceReport(harness.hooks)
  const data = { vendor: 'fortigate', sections: {
    ips_sensors: [{}], ips_settings: [], file_filter_profiles: [{}], waf_profiles: [{}, {}],
    webfilter_profiles: [], automation_stitches: [{}], automation_actions: [{}],
  } }
  const render = (activeSection = 'Security Profiles') => {
    harness.resetCursor()
    return nodes(SourceReport({ data, activeSection, exportStatus: '' }))
  }
  const tab = id => render().find(node => node.props.id === id)
  assert.ok(!render().some(node => node.props['aria-label'] === 'Source subsections'))
  assert.equal(tab('category-More').props.children, 'More (3)')
  assert.ok(!tab('subsection-tab-webfilter_profiles'))
  tab('category-More').props.onClick()
  tab('subsection-tab-waf_profiles').props.onClick()
  tab('subsection-tab-ips_sensors').props.onClick()
  tab('category-More').props.onClick()
  assert.equal(tab('subsection-tab-waf_profiles').props['aria-selected'], true)
  assert.ok(!render().some(node => node.props.className === 'fw-empty-tabs-toggle'))
  assert.ok(!render().some(node => node.type === 'h3' && node.props.children === 'Security Profiles'))
  const automation = render('System & Logs')
  assert.ok(automation.some(node => node.props.id === 'category-Automation'))
  assert.equal(reportSections(data.sections).find(group => group.label === 'System & Logs').totalRows, 2)
})

test('PAN-OS More includes all available sections and ignores a stale target', () => {
  const keys = ['file_blocking_profiles', 'data_filtering_profiles', 'dos_protection_profiles']
  assert.deepEqual(navigationGroups(keys, { More: 'waf_profiles' }), [{ label: 'More', target: keys[0], items: keys }])
})

test('compact defaults preserve explicit zero, disable, false and manually selected fields', () => {
  const row = { name: 'example', vdom: 'root', comment: ' ', entries: [{ id: 5 }], rule_entries: 0,
    referencing_policies: [], usage_status: 'No References Found', policy_references: 0 }
  const columns = defaultColumns([row], 'ips_sensors', 'fortigate')
  assert.deepEqual(columns, ['name', 'rule_entries', 'policy_references'])
  assert.deepEqual(restoreColumnSelection(['entries'], rowColumns([row], 'ips_sensors', 'fortigate'), columns), ['name', 'entries'])
  for (const value of [false, 'disable']) {
    assert.ok(defaultColumns([{ ...row, spam_filtering: value }], 'emailfilter_profiles', 'fortigate').includes('spam_filtering'))
  }
  assert.equal(subtypeFilterTabs('ips_sensors', [row, { ...row, usage_status: 'Unverified' }]).length, 3)
})

test('details preserve rule order, hide sensitive values and omit nested relationship sections', async () => {
  const { SecurityProfileDetails } = await vite.load('/src/features/report/securityProfiles/SecurityProfileDetails.tsx')
  const html = renderToStaticMarkup(createElement(SecurityProfileDetails, {
    subsection: 'ips_sensors', vendor: 'fortigate',
    row: { name: 'inspect', rule_entries: 2, usage_status: 'Referenced', policy_references: 1,
      entries: [{ id: 9, severity: 'critical', password: 'NEVER_SHOW' }, { id: 3, severity: 'medium' }],
      referencing_policies: [{ name: 'policy', status: 'Disabled', assignments: ['Profile Group'] }] },
  }))
  assert.match(html, /Configured Rules/)
  assert.ok(html.indexOf('critical') < html.indexOf('medium'))
  assert.match(html, /Referencing policies \/ rules/)
  assert.doesNotMatch(html, /Profile Group|Advanced Configuration|Source Configuration|Security profile relationships/)
  assert.doesNotMatch(html, /NEVER_SHOW/)
  assert.equal(fieldLabel('urlfilter_table'), 'URL Filter')
  assert.equal(fieldLabel('dns_protection'), 'DNS Protection')
  assert.equal(fieldLabel('safe_search_enforcement'), 'Safe Search')
})

test('switching source snapshot resets category and empty-tab selections', () => {
  const harness = createHookHarness()
  const { SourceReport } = loadSourceReport(harness.hooks)
  const first = { vendor: 'fortigate', source_digest: 'sha-1', sections: { ips_sensors: [{}], file_filter_profiles: [{}], waf_profiles: [{}] } }
  const second = { vendor: 'fortigate', source_digest: 'sha-2', sections: { ips_sensors: [{}], file_filter_profiles: [], waf_profiles: [] } }
  const render = data => {
    harness.resetCursor()
    return nodes(SourceReport({ data, activeSection: 'Security Profiles', exportStatus: '' }))
  }
  render(first).find(node => node.props.id === 'category-More').props.onClick()
  assert.equal(render(first).find(node => node.props.id === 'category-More').props['aria-selected'], true)
  render(second)
  const reset = render(second)
  assert.ok(!reset.some(node => node.props.id === 'category-More'))
  assert.equal(reset.find(node => node.props.id === 'subsection-tab-ips_sensors').props['aria-selected'], true)
})
