import test from 'node:test'
import assert from 'node:assert/strict'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, nodes, loadCjs } from '../../support/testHelpers.mjs'
import * as presentation from '../../../src/features/report/reportPresentation.ts'
import * as formatting from '../../../src/features/report/reportFormatting.ts'

function loadDetails() {
  const harness = createHookHarness()
  const objectStyles = new Proxy({}, { get: (_target, property) => String(property) })
  const useInspectorDialog = loadCjs('../src/components/common/useInspectorDialog.ts', {
    react: harness.hooks,
  }).useInspectorDialog
  const PropertyTable = loadCjs('../src/components/common/PropertyTable.tsx', {
    'react/jsx-runtime': jsxRuntime,
    './PropertyTable.module.css': objectStyles,
  }).PropertyTable
  const module = loadCjs('../src/features/report/ReportDetails.tsx', {
    react: harness.hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/useInspectorDialog': { useInspectorDialog },
    '../../components/common/InspectorDrawer.module.css': objectStyles,
    '../../components/common/PropertyTable': { PropertyTable },
    '../../components/templates/TabBar': { TabBar: 'TabBar' },
    '../../components/common/Button': { Button: 'Button' },
    './presentation/columns': presentation,
    './reportFormatting': formatting,
    './reportPresentation': presentation,
    './identity/IdentityReferences': { IdentityReferences: 'IdentityReferences' },
    './securityProfiles/SecurityProfileDetails': { SecurityProfileDetails: 'SecurityProfileDetails', SecurityProfileReferences: 'SecurityProfileReferences' },
    './ReportDetails.css': {},
    './objects/AddressGroupExplorer': { AddressGroupExplorer: 'AddressGroupExplorer' },
    './objects/analysis/ObjectAnalysisDetails': { ObjectAnalysisDetails: 'ObjectAnalysisDetails' },
    './objects/ObjectReferences': { ObjectReferences: 'ObjectReferences' },
    './relationships/RelationshipInspector': { RelationshipInspector: 'RelationshipInspector' },
    './relationships/RelationshipViewer': { RelationshipViewer: 'RelationshipViewer' },
    './relationships/model': { checkpointVpnRelationships: () => null },
    './relationships/policyModel': { supportsPolicyRelationships: () => false },
    './objects/ObjectExplorer.module.css': objectStyles,
  }, { append: 'export { ReportValue, AllFields }' })
  return { ...module, harness }
}

const byClass = (tree, name) => nodes(tree).filter((node) => String(node.props?.className ?? '').split(/\s+/).includes(name))
const text = (tree) => {
  if (tree == null || typeof tree === 'boolean') return ''
  if (typeof tree === 'string' || typeof tree === 'number') return String(tree)
  if (Array.isArray(tree)) return tree.map(text).join('')
  return text(tree.props?.children)
}
const renderValues = (tree, ReportValue) => {
  if (Array.isArray(tree)) return tree.map((child) => renderValues(child, ReportValue))
  if (!tree || typeof tree !== 'object') return tree
  if (tree.type === ReportValue || (typeof tree.type === 'function' && tree.type.__reportExpandable)) {
    return renderValues(tree.type(tree.props), ReportValue)
  }
  return { ...tree, props: { ...tree.props, children: renderValues(tree.props?.children, ReportValue) } }
}
const withWindow = (callback) => {
  const original = globalThis.window
  globalThis.window = { matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }) }
  try { return callback() } finally {
    if (original === undefined) delete globalThis.window
    else globalThis.window = original
  }
}

test('keeps empty fields out of the default Details tab', () => {
  const { ReportDetails, ReportValue } = loadDetails()
  const dialog = withWindow(() => ReportDetails({
    row: { name: 'edge-policy', policy_id: 'p-0', enabled: false, retry_count: 0, comment: '', members: [] },
    subsection: 'policies',
    onClose() {},
  }))
  const tree = nodes(renderValues(dialog, ReportValue))
  assert.ok(text(tree).includes('edge-policy'))
  assert.ok(!text(tree).includes('Empty / not reported fields'))
  assert.ok(!nodes(dialog).find(n => n.type === 'TabBar').props.tabs.some(t => t.id === 'fields'))
  assert.ok(nodes(dialog).some(n => n.type === 'details' && n.props.className === 'inspector-advanced'))
  assert.ok(!text(tree).includes('raw_extra'))
})

test('shows five primitive values first and keeps duplicates in reversible native disclosure', () => {
  const { ReportValue } = loadDetails()
  const tree = ReportValue({ value: ['2001:db8::1', '2001:db8::1', '2001:db8::2', '2001:db8::3', '2001:db8::4', '2001:db8::5', '2001:db8::5', '2001:db8::6'], fieldKey: 'members' })
  assert.equal(byClass(tree, 'report-value-list').length, 2)
  assert.equal(byClass(tree, 'report-value-list')[0].props.children.length, 5)
  assert.match(text(tree), /Show 3 more values/)
  assert.equal(text(tree).match(/2001:db8::5/g)?.length, 2)
  assert.equal(nodes(tree).filter((node) => node.type === 'details').length, 1)
})

test('renders sanitized nested data and uses safe names or Entry N for records', () => {
  const { ReportValue } = loadDetails()
  const safe = presentation.safeValue({
    password: 'should not render',
    members: [
      { name: 'IPv6 member', ip: '2001:db8::9', psk: 'also hidden' },
      { ip: '2001:db8::10' },
    ],
    nested: { comment: 'Long note\nwith another line' },
  })
  const records = renderValues(ReportValue({ value: safe.members }), ReportValue)
  const note = renderValues(ReportValue({ value: safe.nested }), ReportValue)
  assert.ok(text(records).includes('IPv6 member'))
  assert.ok(text(records).includes('Entry 2'))
  assert.ok(text(records).includes('2001:db8::9'))
  assert.ok(text(note).includes('Long note\nwith another line'))
  assert.ok(!JSON.stringify(safe).includes('should not render'))
  assert.ok(!JSON.stringify(safe).includes('also hidden'))
  assert.equal(byClass(records, 'report-nested-records').length, 1)
  const mixed = renderValues(ReportValue({ value: [{ address: '2001:db8::12' }, false] }), ReportValue)
  assert.ok(text(mixed).includes('Entry 1'))
  assert.ok(text(mixed).includes('Entry 2'))
})

test('keeps arrows native in content and handles unmodified arrows only in navigation', () => {
  const { ReportDetails, ReportValue } = loadDetails()
  let previous = 0
  let next = 0
  const dialog = withWindow(() => ReportDetails({ row: { name: 'item' }, onClose() {}, previous: () => previous++, next: () => next++ }))
  const nav = nodes(dialog).find((node) => node.props?.['aria-label'] === 'Record navigation')
  assert.ok(nav)
  const fire = (handler, key, modifiers = {}) => {
    let prevented = false
    handler({ key, ...modifiers, preventDefault() { prevented = true } })
    return prevented
  }
  assert.equal(fire(nav.props.onKeyDown, 'ArrowUp'), true)
  assert.equal(fire(nav.props.onKeyDown, 'ArrowDown'), true)
  assert.equal(fire(nav.props.onKeyDown, 'ArrowDown', { ctrlKey: true }), false)
  assert.equal(previous, 1)
  assert.equal(next, 1)
  assert.equal(fire(dialog.props.onKeyDown, 'ArrowDown'), false)
  assert.equal(next, 1)
  let closeCount = 0
  const escapeDialog = withWindow(() => ReportDetails({ row: { name: 'escape' }, onClose: () => closeCount++ }))
  escapeDialog.props.onKeyDown({ key: 'Escape', preventDefault() {} })
  escapeDialog.props.onCancel({ preventDefault() {} })
  assert.equal(closeCount, 1)
})

test('preserves full visible and accessible identity, scope, IDs, and close action', () => {
  const { ReportDetails, ReportValue } = loadDetails()
  const title = 'policy-name-that-is-intentionally-long-'.repeat(3)
  const dialog = withWindow(() => ReportDetails({ row: { policy_name: title, policy_id: 'policy-42', scope: 'root-vdom' }, subsection: 'policies', onClose() {} }))
  assert.match(dialog.props['aria-label'], new RegExp(title))
  const tree = nodes(renderValues(dialog, ReportValue))
  assert.ok(text(tree).includes(title))
  assert.ok(text(tree).includes('root-vdom'))
  assert.ok(text(tree).includes('policy-42'))
  assert.ok(tree.some((node) => node.props?.['aria-label'] === 'Close details'))
})

test('profile inspector mounts only the selected flat task tab', () => {
  const { ReportDetails, harness } = loadDetails()
  const row = { name: 'default', vdom: 'root', policy_references: 312, referencing_policies: [{ name: 'P1' }] }
  const render = () => { harness.resetCursor(); return withWindow(() => ReportDetails({ row, subsection: 'ips_sensors', vendor: 'fortigate', onClose() {} })) }
  let tree = nodes(render())
  const tabs = () => tree.find(n => n.type === 'TabBar')
  assert.deepEqual(tabs().props.tabs.map(t => t.id), ['details', 'relationships'])
  assert.equal(tabs().props.tabs[1].count, 312)
  assert.ok(tree.some(n => n.type === 'SecurityProfileDetails'))
  assert.ok(!tree.some(n => n.type === 'SecurityProfileReferences'))
  tabs().props.onChange('relationships')
  tree = nodes(render())
  assert.equal(tree.find(n => n.type === 'SecurityProfileReferences').props.inline, true)
  assert.ok(!tree.some(n => n.type === 'SecurityProfileDetails'))
  tabs().props.onChange('details')
  tree = nodes(render())
  assert.ok(tree.some(n => n.type === 'details' && n.props.className === 'inspector-advanced'))
  assert.ok(!tree.some(n => n.type === 'SecurityProfileReferences'))
})
test('All Fields searches sanitized fields and preserves zero and false', () => {
  const { AllFields, ReportValue, harness } = loadDetails()
  const groups = presentation.detailGroups({ name: 'example', enabled: false, retry_count: 0, comment: '', password: 'NEVER_SHOW' }, '', '')
  const render = () => { harness.resetCursor(); return renderValues(AllFields({ groups }), ReportValue) }
  let tree = render()
  assert.ok(text(tree).includes('false'))
  assert.ok(text(tree).includes('0'))
  assert.ok(!text(tree).includes('NEVER_SHOW'))
  assert.ok(!text(tree).includes('Empty / not reported fields'))
  nodes(tree).find(n => n.props['aria-label'] === 'Find configuration field').props.onChange({ target: { value: 'retry' } })
  tree = render()
  assert.match(text(tree), /retry/i)
  assert.ok(!text(tree).includes('false'))
  nodes(tree).find(n => n.props['aria-label'] === 'Find configuration field').props.onChange({ target: { value: '' } })
  nodes(tree).find(n => n.props.type === 'checkbox').props.onChange({ target: { checked: true } })
  assert.ok(text(render()).includes('Empty / not reported fields'))
})

test('inspector uses subsection-aware text instead of type and state pills', () => {
  const { ReportValue } = loadDetails()
  const check = (subsection, fieldKey, value, tone, displayed = String(value)) => {
    const rendered = ReportValue({ subsection, fieldKey, value })
    assert.ok(!String(rendered.props.className).includes('fw-badge'))
    if (tone) assert.ok(byClass(rendered, 'inventory-tone-' + tone).length)
    else assert.ok(!String(rendered.props.className).includes('inventory-tone-'))
    assert.equal(text(rendered), displayed)
  }
  check('interfaces', 'kind', 'vlan', null)
  check('interfaces', 'status', 'disabled', 'muted', 'Disabled')
  check('policies', 'action', 'deny', 'deny', 'Deny')
  check('policies', 'status', 'enable', null, 'Enabled')
  check('addresses', 'resolution_status', 'ambiguous', 'warn', 'Ambiguous')
  check('certificates', 'certificate_status', 'expired', 'deny', 'Expired')
  check('local_users', 'account_status', 'Unverified', 'muted')
  check('automation_stitches', 'status', 'disable', 'muted', 'Disabled')
})

test('interface inspector hides duplicate primary labels and keeps source evidence', () => {
  const { ReportDetails } = loadDetails()
  const row = { name: 'fortilink', display_name: '◆ fortilink', kind: 'aggregate', type: 'aggregate', aggregate: 'fortilink', topology_path: ['fortilink'], fortilink: 'enable', allowaccess: ['ping'], snmp_index: 8 }
  const tree = nodes(withWindow(() => ReportDetails({ row, subsection: 'interface_topology', vendor: 'fortigate', onClose() {} })))
  const labels = tree.filter(n => n.type === 'dt').map(n => text(n))
  assert.ok(!labels.includes('Display Name'))
  assert.ok(!labels.includes('Type'))
  assert.ok(!labels.includes('Aggregate'))
  assert.ok(labels.includes('Management access'))
  assert.ok(tree.some(n => n.type === 'details' && n.props.className === 'inspector-advanced'))
})

test('inspector expansion has explicit labels and restores its existing width', () => {
  const { ReportDetails, harness } = loadDetails()
  const props = { row: { name: 'policy' }, subsection: 'policies', onClose() {} }
  const render = () => withWindow(() => { harness.resetCursor(); return ReportDetails(props) })
  const control = (tree) => nodes(tree).find(n => n.props?.className === 'fw-drawer-expand-btn')
  let dialog = render()
  assert.equal(text(control(dialog)), 'Expand')
  assert.equal(control(dialog).props['aria-label'], 'Expand inspector')
  const originalWidth = dialog.props.style.width
  control(dialog).props.onClick()
  dialog = render()
  assert.equal(text(control(dialog)), 'Restore')
  assert.equal(control(dialog).props['aria-label'], 'Restore inspector width')
  assert.match(dialog.props.style.width, /960px/)
  control(dialog).props.onClick()
  dialog = render()
  assert.equal(text(control(dialog)), 'Expand')
  assert.equal(dialog.props.style.width, originalWidth)
})

test('record navigation and close use shared compact icon buttons, expansion uses a text button', () => {
  const { ReportDetails } = loadDetails()
  const tree = nodes(withWindow(() => ReportDetails({ row: { name: 'policy' }, subsection: 'policies', onClose() {}, previous() {}, next() {} })))
  for (const label of ['Previous item', 'Next item', 'Close details']) {
    const control = tree.find(n => n.props?.['aria-label'] === label)
    assert.equal(control.type, 'Button')
    assert.equal(control.props.variant, 'secondary')
    assert.equal(control.props.size, 'compact')
    assert.equal(control.props.iconOnly, true)
  }
  const expand = tree.find(n => n.props?.['aria-label'] === 'Expand inspector')
  assert.equal(expand.type, 'Button')
  assert.equal(expand.props.iconOnly, undefined)
})
