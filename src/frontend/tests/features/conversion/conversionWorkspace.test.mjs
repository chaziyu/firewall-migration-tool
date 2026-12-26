import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

const pair = { pair_id: 'fortigate_to_palo_alto', target_vendor: 'palo_alto', target_version: '11.1', supported_scopes: ['full', 'addresses'] }
const selectorProps = { selectedPair: pair.pair_id, scope: 'full', busy: false, hasResult: false, onSelectPair() {}, onSelectScope() {}, onConvert() {} }

test('single target is static, multiple targets use one shared compact selector', async () => {
  const { PairScopeSelector } = await vite.load('/src/features/conversion/components/PairScopeSelector.tsx')
  const single = renderToStaticMarkup(createElement(PairScopeSelector, { ...selectorProps, pairs: [pair] }))
  assert.match(single, /PAN-OS 11\.1/)
  assert.doesNotMatch(single, /aria-label="Target"/)
  assert.match(single, /aria-label="Scope"/)
  assert.match(single, /button-compact/)
  const multiple = renderToStaticMarkup(createElement(PairScopeSelector, { ...selectorProps, pairs: [pair, { ...pair, pair_id: 'second', target_vendor: 'fortigate', target_version: '7.4.6' }] }))
  assert.match(multiple, /aria-label="Target"/)
  assert.match(multiple, /FortiGate 7\.4\.6/)
})

test('mapping editor prefills a pending suggestion and preserves numeric and boolean option types', async () => {
  const { MappingEditor } = await vite.load('/src/features/conversion/components/MappingEditor.tsx')
  const { mappingPatch } = await vite.load('/src/features/conversion/presentation.ts')
  const fields = [
    { key: 'vsys', label: 'Target VSYS', value: null, suggested_value: 'vsys1', choices: [], required: true, status: 'pending' },
    { key: 'routers:default', label: 'VRF', value: 0, input_type: 'number', mapping_path: ['routers', 'default'], choices: [], required: true, status: 'confirmed' },
    { key: 'settings:enabled', label: 'Enabled', value: false, mapping_path: ['settings', 'enabled'], choices: [true, false], required: true, status: 'confirmed' },
  ]
  const markup = renderToStaticMarkup(createElement(MappingEditor, { mappings: fields, busy: false, onApply: async () => true }))
  assert.match(markup, /value="vsys1"/)
  assert.match(markup, /Apply mappings/)
  assert.doesNotMatch(markup, /aria-label="VRF"/)
  const patch = mappingPatch(fields, field => field.value ?? field.suggested_value)
  assert.deepEqual(JSON.parse(JSON.stringify(patch)), { vsys: 'vsys1', routers: { default: 0 }, settings: { enabled: false } })
})
