import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import ts from 'typescript'
import { createHookHarness } from '../../support/testHelpers.mjs'

import { ROOT, loadModuleGraph, loadAdapter, mockBackendRecommendations } from './migrationWorkflowFixtures.mjs'

test('UnifiedMigrationWorkflow has removed legacy Advanced review components', () => {
  const componentSource = readFileSync(path.join(ROOT, 'src/features/migration/UnifiedMigrationWorkflow.tsx'), 'utf8')
  for (const forbidden of ['Advanced review', './MigrationReview', './MigrationWorkflow', './MigrationPairWorkflow', 'showAdvanced']) {
    assert.ok(!componentSource.includes(forbidden), `Unexpected legacy reference: ${forbidden}`)
  }
})

test('backend catalog filters unsupported pairs and preserves destination limits', () => {
  const { availableMigrationPairs, partialExportFilename } = loadModuleGraph('src/features/migration/adapters/registry.ts')
  const pair = { pair_id: 'palo_alto_to_fortigate', source_vendor: 'palo_alto', target_vendor: 'fortigate', export_available: true, destination_aware_available: true, supported_target_versions: ['7.4.6'] }
  assert.equal(availableMigrationPairs([pair], 'palo_alto').length, 1)
  assert.equal(availableMigrationPairs([pair], 'palo_alto')[0].targetUploadAvailable, true)
  assert.equal(availableMigrationPairs([{ ...pair, export_available: false }], 'palo_alto').length, 0)
  assert.equal(availableMigrationPairs([pair], 'checkpoint').length, 0)
  assert.equal(partialExportFilename('candidate.conf'), 'candidate_PARTIAL.conf')
  assert.equal(partialExportFilename('candidate_PARTIAL.conf'), 'candidate_PARTIAL.conf')
})

test('destination contracts require explicit completeness and keep management scopes distinct', () => {
  const { destinationSettings, destinationProfile } = loadModuleGraph('src/features/migration/destinationProfiles.ts')
  const srx = destinationSettings('palo_alto_to_juniper_srx', 'root', [], '', '')
  assert.deepEqual(srx.metadata.complete_families, [])
  assert.equal(srx.values.target_context, 'root')
  assert.throws(() => destinationSettings('palo_alto_to_juniper_srx', 'root', ['schedules'], '', ''))
  assert.ok(destinationProfile('fortigate_to_juniper_srx').families.includes('schedules'))
  assert.throws(() => destinationSettings('palo_alto_to_cisco_ftd', 'Global', [], 'manager', 'invalid'))
  const cp = destinationSettings('fortigate_to_checkpoint', 'Domain-A', ['objects'], 'manager', '')
  assert.equal(cp.values.target_mode, 'existing')
  assert.equal(cp.values.management_domain, 'Domain-A')
})

test('selective scope expands dependencies and entire approval groups without accepting blocked siblings', () => {
  const { expandGenericDispositionSelection } = loadModuleGraph('src/features/migration/adapters/normalization.ts')
  const rows = [
    { key:'a', family:'address', dependencies:[], render_disposition:'CREATE' },
    { key:'p', family:'policy', dependencies:['a'], render_disposition:'CREATE', approval_group:'traffic' },
    { key:'n', family:'nat', dependencies:['a'], render_disposition:'CREATE', approval_group:'traffic' },
    { key:'s', family:'service', dependencies:[], render_disposition:'CREATE' },
  ]
  assert.deepEqual(expandGenericDispositionSelection(rows, ['Policies']), ['a','p','n'])
  assert.deepEqual(expandGenericDispositionSelection(rows.map(row => row.key === 'n' ? {...row, blockers:['unproven']} : row)), ['a','s'])
  assert.throws(() => expandGenericDispositionSelection(rows.map(row => row.key === 'n' ? {...row, blockers:['unproven']} : row), ['Policies']))
})

test('mapping proposals are pair-bound, allowlisted and cannot import approvals or unknown keys', () => {
  const { buildMappingDocument, importMappingDocument } = loadModuleGraph('src/features/migration/migrationMappingDocument.ts')
  const fields = [{key:'interfaces.wan1',groupKind:'mapping',fieldRole:'target_interface'},{key:'secret',groupKind:'mapping',fieldRole:'target_interface'},{key:'source_scope',groupKind:'global',fieldRole:'value'}]
  const file = buildMappingDocument('palo_alto_to_fortigate', fields, {'interfaces.wan1':'port2',secret:'hidden',source_scope:'vsys1'})
  assert.ok(!file.includes('hidden'))
  assert.deepEqual(importMappingDocument(file, 'palo_alto_to_fortigate', fields).values, {'interfaces.wan1':'port2'})
  assert.throws(() => importMappingDocument(file, 'fortigate_to_palo_alto', fields))
  const injected = JSON.stringify({...JSON.parse(file), mappings:{'interfaces.wan1':'port3','__proto__.polluted':'yes','source_scope':'other'}})
  const imported = importMappingDocument(injected, 'palo_alto_to_fortigate', fields)
  assert.deepEqual(imported.values, {'interfaces.wan1':'port3'})
  assert.equal(imported.ignored, 2)
})

test('FortiGate real decision IDs become typed option paths without losing dotted names', () => {
  const { fortigateTargetFields, buildFortigateTargetOptions } = loadModuleGraph('src/features/migration/adapters/fortigateTargetOptions.ts')
  const req = (scope, kind, name, field) => ({ key: JSON.stringify([scope, kind, name, field]), source_vdom: scope, source_kind: kind, source_name: name, target_field: field, label: field })
  const base = { source_vdom: 'root', interfaces: {}, nat_evidence: {} }
  const fields = fortigateTargetFields('asa', [
    req('root', 'interface', 'vlan.10', 'asa_interface'), req('other', 'interface', 'port2', 'asa_interface'),
    { ...req('root', 'nat', '42', 'nat_return_routing'), key: '["root","nat","42"]' },
  ], {}, base)
  assert.equal(fields.length, 4)
  assert.ok(fields.every(f => f.required === false && f.autoSuggest === false))
  const values = Object.fromEntries(fields.map(f => [f.key, ({ target_interface: 'GigabitEthernet0/1.10', nameif: 'inside', security_level: '100', value: 'false' })[f.fieldRole]]))
  assert.deepEqual(buildFortigateTargetOptions('asa', base, values), {
    source_vdom: 'root', interfaces: { root: { 'vlan.10': { interface: 'GigabitEthernet0/1.10', nameif: 'inside', security_level: 100 } } },
    nat_evidence: { '["root","nat","42"]': { return_routing_confirmed: false } },
  })
  delete values[fields.find(f => f.fieldRole === 'security_level').key]
  assert.deepEqual(buildFortigateTargetOptions('asa', base, values).interfaces, { root: {} })
  const srxBase = { source_vdom: 'root', interfaces: {}, zones: {}, interface_zones: {} }
  const srxFields = fortigateTargetFields('srx', [
    req('root', 'interface', 'port.10', 'target_interface'), req('root', 'interface', 'port.10', 'target_zone'), req('root', 'zone', 'LAN', 'target_zone'), req('other', 'interface', 'port2', 'target_interface'),
  ], {}, srxBase)
  assert.equal(srxFields.length, 4)
  const srxValues = Object.fromEntries(srxFields.map(f => [f.key, f.fieldRole === 'target_interface' ? 'ge-0/0/1' : f.fieldRole === 'unit' ? '10' : f.sourceName === 'LAN' ? 'lan' : 'inside']))
  assert.deepEqual(buildFortigateTargetOptions('srx', srxBase, srxValues), {
    source_vdom: 'root', interfaces: { root: { 'port.10': { target_interface: 'ge-0/0/1', unit: 10 } } }, zones: { root: { LAN: 'lan' } }, interface_zones: { root: { 'port.10': 'inside' } },
  })
  const cpFields = fortigateTargetFields('checkpoint', ['source_vdom', 'install_on'].map(field => ({ key: 'checkpoint:' + field, source_kind: 'target', target_field: field, label: field })), {}, {})
  assert.deepEqual(cpFields.map(f => f.key), ['source_vdom', 'install_on'])
  assert.deepEqual(buildFortigateTargetOptions('checkpoint', { target_mode: 'existing', install_on: [] }, { source_vdom: 'root', install_on: 'gw1, gw2' }), { target_mode: 'existing', source_vdom: 'root', install_on: ['gw1', 'gw2'] })
})


test('returning from results reuses unchanged output and invalidates changed inputs or selection', async () => {
  const harness = createHookHarness()
  const source = readFileSync(path.join(ROOT, 'src/features/migration/hooks/useMigrationWorkflow.ts'), 'utf8')
    .replaceAll("import.meta.env.VITE_BROWSER_RUNTIME", "'0'")
  const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText
  const exports = {}
  const pair = { id: 'palo_alto_to_fortigate' }
  let prepares = 0, converts = 0
  const mocks = {
    react: harness.hooks,
    '../../../platform/desktop/files': {},
    '../adapters/registry': {
      availableMigrationPairs: (pairs) => pairs,
      async prepareUnifiedMigration(pairId) {
        prepares++
        return { pairId, fields: [], reviewItems: [{ disposition: 'CREATE', category: 'Objects' }, { disposition: 'CREATE', category: 'Policies' }], raw: {} }
      },
      async executeUnifiedConversion(pairId) { converts++; return { pairId, commandPreview: 'config-' + converts, downloads: [] } },
    },
    '../pairApi': { async loadMigrationPairs() { return [pair] } },
  }
  new Function('require', 'exports', compiled)(name => { assert.ok(name in mocks, name); return mocks[name] }, exports)
  const props = { preview: { vendor: 'palo_alto' }, sourceEvidence: { source_text: '<config/>' }, sourceKey: 'source-1' }
  const render = () => { harness.resetCursor(); return exports.useMigrationWorkflow(props) }
  const settle = async () => {
    let view
    for (let i = 0; i < 6; i++) { view = render(); harness.flushEffects(); await new Promise(resolve => setImmediate(resolve)) }
    return render()
  }
  let view = await settle()
  assert.equal(view.phase, 'matching')
  assert.equal(prepares, 1)
  await view.handleConvertClick()
  view = render()
  assert.equal(view.phase, 'done')
  const original = view.result
  view.setPhase('matching')
  view = render()
  assert.equal(view.resultCurrent, true)
  await view.handleConvertClick()
  view = render()
  assert.equal(view.phase, 'done')
  assert.equal(view.result, original)
  assert.equal(converts, 1)
  view.setPhase('matching')
  view.setSelectedCategories(['Policies'])
  view = render()
  assert.equal(view.resultCurrent, false)
  await view.handleConvertClick()
  view = render()
  assert.equal(converts, 2)
  view.setPhase('matching')
  view.setMatchValues({ zone: 'new' })
  view = render()
  assert.equal(view.reviewCurrent, false)
  await view.handleConvertClick()
  view = render()
  assert.equal(prepares, 2)
  assert.equal(converts, 2)
  await view.handleConvertClick()
  assert.equal(converts, 3)
  props.sourceKey = 'source-2'
  view = await settle()
  assert.equal(view.result, null)
  assert.equal(prepares, 3)
  assert.equal(exports.migrationResultKey('s', 'p', 'v', ['A','B']), exports.migrationResultKey('s', 'p', 'v', ['B','A']))
  assert.notEqual(exports.migrationResultKey('s', 'p', 'v'), exports.migrationResultKey('s', 'p', 'v', []))
})
