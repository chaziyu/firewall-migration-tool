import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

const pair = { pair_id: 'fortigate_to_palo_alto', target_vendor: 'palo_alto', target_version: '11.1', supported_scopes: ['full', 'addresses'] }
const selectorProps = { selected: pair.pair_id, onSelect() {} }

test('VPN candidates show secure completion and selector evidence', async () => {
  const { ConversionResults } = await vite.load('/src/features/conversion/components/ConversionResults.tsx')
  const items = [{ key: 'vpn:root:branch', family: 'vpn', source_scope: 'root',
    source_kind: 'ipsec_phase1', source_name: 'branch', target_kind: 'ipsec_tunnel',
    target_name: 'vpn-1', status: 'needs_input', reason: 'VPN export is held.', dependencies: [],
    details: [{ label: 'Proxy ID', value: '192.0.2.0/24 → 203.0.113.0/24' },
      { label: 'Required action', value: 'Configure the pre-shared key securely' }] }]
  const markup = renderToStaticMarkup(createElement(ConversionResults, { items }))
  assert.match(markup, /Action required/)
  assert.match(markup, /Configure the pre-shared key securely/)
  assert.match(markup, /203\.0\.113\.0\/24/)
})

test('large retained CLI renders a bounded window', async () => {
  const { CliDraftViewer } = await vite.load('/src/components/common/CliDraftViewer.tsx')
  const lines = Array.from({ length: 12000 }, (_, i) => `set address host-${i}`)
  const markup = renderToStaticMarkup(createElement(CliDraftViewer, { lines }))
  assert.match(markup, /12,000 lines/)
  assert.match(markup, /host-0/)
  assert.doesNotMatch(markup, /host-11999/)
  assert.ok((markup.match(/fw-cli-draft-line"/g) ?? []).length < 200)
})

test('single target is static, multiple targets use one shared compact selector', async () => {
  const { TargetSelector } = await vite.load('/src/features/conversion/components/TargetSelector.tsx')
  const single = renderToStaticMarkup(createElement(TargetSelector, { ...selectorProps, pairs: [pair] }))
  assert.match(single, /PAN-OS/)
  assert.doesNotMatch(single, /11\.1/)
  assert.doesNotMatch(single, /aria-label="Target"/)
  assert.doesNotMatch(single, /aria-label="Scope"/)
  assert.doesNotMatch(single, /Convert|button-compact/)
  const multiple = renderToStaticMarkup(createElement(TargetSelector, { ...selectorProps, pairs: [pair, { ...pair, pair_id: 'second', target_vendor: 'fortigate', target_version: '7.4.6' }] }))
  assert.match(multiple, /aria-label="Target"/)
  assert.match(multiple, /FortiGate/)
  assert.doesNotMatch(multiple, /7\.4\.6|11\.1/)
})

test('mapping editor preserves effective numeric and boolean values in a draft', async () => {
  const { MappingEditor } = await vite.load('/src/features/conversion/components/MappingEditor.tsx')
  const { mappingPatch } = await vite.load('/src/features/conversion/presentation.ts')
  const fields = [
    { key: 'vsys', label: 'Target VSYS', value: 'vsys1', choices: [], required: true, status: 'resolved' },
    { key: 'routers:default', label: 'VRF', value: 0, input_type: 'number', mapping_path: ['routers', 'default'], choices: [], required: true, status: 'resolved' },
    { key: 'settings:enabled', label: 'Enabled', value: false, mapping_path: ['settings', 'enabled'], choices: [true, false], required: true, status: 'resolved' },
  ]
  const markup = renderToStaticMarkup(createElement(MappingEditor, { mappings: fields, busy: false, draft: { vsys: 'vsys1' }, onDraftChange() {}, onApply: async () => true }))
  assert.match(markup, /value="vsys1"/)
  assert.match(markup, /Apply changes/)
  assert.match(markup, /aria-label="VRF"/)
  assert.match(markup, /Reset to automatic/)
  const patch = mappingPatch(fields, field => field.value)
  assert.deepEqual(JSON.parse(JSON.stringify(patch)), { vsys: 'vsys1', routers: { default: 0 }, settings: { enabled: false } })
})

test('inline evidence retains scoped mapping corrections and actionable findings', async () => {
  const { evidenceRows } = await vite.load('/src/features/conversion/presentation.ts')
  const { ConversionResults } = await vite.load('/src/features/conversion/components/ConversionResults.tsx')
  const item = { key: 'root:port1', family: 'topology', source_scope: 'root', source_kind: 'interface',
    source_name: 'port1', target_kind: 'interface', target_name: 'ethernet1/1', status: 'converted', dependencies: [] }
  const other = { ...item, key: 'other:port1', source_scope: 'other' }
  const mapping = { key: 'root-zone', family: 'topology', source_scope: 'root', source_name: 'port1',
    label: 'Target zone', value: 'LAN', choices: [], status: 'resolved', provenance: 'assumption', required: true }
  const global = { ...mapping, key: 'global', family: 'general', source_name: '', source_scope: '', label: 'Target VSYS', value: null, status: 'required' }
  const warning = { code: 'COMPAT', severity: 'warning', message: 'Check target port', family: 'topology',
    source_scope: 'root', source_name: 'port1', target_kind: 'interface', target_name: 'ethernet1/1', dependencies: [] }
  const info = { ...warning, code: 'INFO', severity: 'info', message: 'Routine informational message' }
  const unmatched = { ...warning, code: 'GLOBAL', family: 'general', source_name: '', source_scope: '', target_kind: '', target_name: '', message: 'Global warning' }
  const rows = evidenceRows([item, other], [mapping, global], [warning, warning, info, unmatched])
  assert.equal(rows.length, 4)
  assert.equal(rows[0].findings.length, 1)
  assert.equal(rows[0].mappings[0].key, 'root-zone')
  assert.equal(rows[1].mappings.length, 0)
  assert.equal(rows[1].findings.length, 0)
  assert.equal(rows[2].status, 'needs_input')
  assert.equal(rows[3].status, 'warning')
  const markup = renderToStaticMarkup(createElement(ConversionResults, { items: [item, other], mappings: [mapping, global],
    diagnostics: [warning, warning, info, unmatched], onDraftChange() {}, onApply: async () => true }))
  assert.match(markup, /Check target port/)
  assert.match(markup, /Target zone: LAN \(Assumption\)/)
  assert.match(markup, /Edit mapping/)
  assert.doesNotMatch(markup, /Routine informational message|Conversion findings|Mapping overrides/)
})

test('Phase 2 findings attach to the parent VPN result, not a standalone row', async () => {
  const { evidenceRows } = await vite.load('/src/features/conversion/presentation.ts')
  const parent = { key: 'vpn:root:branch', family: 'vpn', source_scope: 'root', source_kind: 'ipsec_phase1',
    source_name: 'branch', target_kind: 'ipsec_tunnel', target_name: '', status: 'blocked', dependencies: [] }
  const finding = { code: 'VPN_UNSUPPORTED_SEMANTIC', severity: 'warning', message: 'Tunnel interface: vrf',
    family: 'vpn', source_scope: 'root', source_name: 'child', target_kind: '', target_name: '', dependencies: [parent.key] }
  const rows = evidenceRows([parent], [], [finding])
  assert.equal(rows.length, 1)
  assert.equal(rows[0].findings.length, 1)
})
