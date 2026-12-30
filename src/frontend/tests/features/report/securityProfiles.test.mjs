import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createHookHarness, createSharedVite, loadSourceReport, nodes } from '../../support/testHelpers.mjs'
import { fieldLabel, reportSections, defaultColumns, restoreColumnSelection, rowColumns, subtypeFilterTabs } from '../../../src/features/report/reportPresentation.ts'
import { auditSeverityTone, certificateStatusTone } from '../../../src/features/report/presentation/securityAudit.ts'
import { navigationGroups } from '../../../src/features/report/securityProfiles/categories.ts'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('profile tabs restore the last More subsection, retain counts and hide empty categories', () => {
  const harness = createHookHarness()
  const { SourceReport } = loadSourceReport(harness.hooks)
  const data = { vendor: 'fortigate', sections: {
    ips_sensors: [{ name: 'ips1' }], ips_settings: [], file_filter_profiles: [{ name: 'ff1' }], waf_profiles: [{ name: 'waf1' }, { name: 'waf2' }],
    webfilter_profiles: [], automation_stitches: [{ name: 'as1' }], automation_actions: [{ name: 'aa1' }],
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
  assert.ok(!render().some(node => node.props?.id === 'subsection-tab-antivirus_profiles'))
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
  const first = { vendor: 'fortigate', source_digest: 'sha-1', sections: { ips_sensors: [{ name: 'ips1' }], file_filter_profiles: [{ name: 'ff1' }], waf_profiles: [{ name: 'waf1' }] } }
  const second = { vendor: 'fortigate', source_digest: 'sha-2', sections: { ips_sensors: [{ name: 'ips1' }], file_filter_profiles: [], waf_profiles: [] } }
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


test('IPS settings render actual values rather than one-field inventory summaries', async () => {
  const { SingletonPropertyGrid } = await vite.load('/src/features/report/SingletonPropertyGrid.tsx')
  const { isScopedSettingsSection } = await vite.load('/src/features/report/presentation/singleton.ts')
  for (const row of [{ vdom: 'root', proxy_inline_ips: 'disable' }, { vdom: 'root', additional_settings: { proxy_inline_ips: 'disable' } }]) {
    const html = renderToStaticMarkup(createElement(SingletonPropertyGrid, { row, subsection: 'ips_settings', vendor: 'fortigate' }))
    assert.match(html, /Proxy-mode inline IPS/)
    assert.match(html, /Disabled/)
    assert.doesNotMatch(html, /1 fields/)
  }
  for (const key of ['ips_settings', 'antivirus_settings', 'router_settings', 'system_ike']) assert.equal(isScopedSettingsSection(key, 'fortigate'), true)
  for (const key of ['ips_sensors', 'antivirus_profiles', 'nac_policies']) assert.equal(isScopedSettingsSection(key, 'fortigate'), false)
  assert.equal(isScopedSettingsSection('ips_settings', undefined), false)
  assert.equal(isScopedSettingsSection('ips_settings'), false)
})


test('IPS settings navigation uses scoped property grids and retains inventory presentation for sensors', () => {
  const harness = createHookHarness()
  const { SourceReport } = loadSourceReport(harness.hooks)
  const data = { vendor: 'fortigate', sections: {
    ips_sensors: [{ name: 'default', vdom: 'root' }],
    ips_settings: [{ vdom: 'root', proxy_inline_ips: 'disable' }, { vdom: 'tenant', proxy_inline_ips: 'enable' }],
  } }
  const render = () => { harness.resetCursor(); return nodes(SourceReport({ data, activeSection: 'Security Profiles', exportStatus: '' })) }
  const settingsTab = render().find(node => node.props.id === 'subsection-tab-ips_settings')
  assert.ok(settingsTab)
  settingsTab.props.onClick()
  let tree = render()
  const settingsScope = tree.find(node => node.props['aria-label'] === 'Filter settings scope')
  assert.ok(settingsScope)
  settingsScope.props.onChange({ target: { value: 'tenant' } })
  tree = render()
  assert.equal(tree.find(node => node.props['aria-label'] === 'Filter settings scope').props.value, 'tenant')
})

test('audit severity and certificate status preserve meaningful review semantics', () => {
  for (const severity of ['Critical', 'High', 'error']) assert.equal(auditSeverityTone(severity), 'deny')
  for (const severity of ['Medium', 'Warning', 'warn']) assert.equal(auditSeverityTone(severity), 'warn')
  assert.equal(auditSeverityTone('Info'), 'muted')
  assert.equal(certificateStatusTone('Valid'), 'neutral')
  assert.equal(certificateStatusTone('Expired'), 'deny')
  assert.equal(certificateStatusTone('Expiring Soon'), 'warn')
  assert.equal(certificateStatusTone('Unverified'), 'warn')
  assert.equal(certificateStatusTone('No PEM'), 'muted')
})
