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

test('backend catalog filters unsupported pairs without exposing target upload', () => {
  const { availableMigrationPairs, partialExportFilename } = loadModuleGraph('src/features/migration/adapters/registry.ts')
  const pair = { pair_id: 'palo_alto_to_fortigate', source_vendor: 'palo_alto', target_vendor: 'fortigate', export_available: true, destination_aware_available: true, supported_target_versions: ['7.4.6'] }
  assert.equal(availableMigrationPairs([pair], 'palo_alto').length, 1)
  assert.equal('targetUploadAvailable' in availableMigrationPairs([pair], 'palo_alto')[0], false)
  assert.equal(availableMigrationPairs([{ ...pair, export_available: false }], 'palo_alto').length, 0)
  assert.equal(availableMigrationPairs([pair], 'checkpoint').length, 0)
  assert.equal(partialExportFilename('candidate.conf'), 'candidate_PARTIAL.conf')
  assert.equal(partialExportFilename('candidate_PARTIAL.conf'), 'candidate_PARTIAL.conf')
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

test('returning from results reuses unchanged output and invalidates changed inputs or selection', async () => {
  const harness = createHookHarness()
  const source = readFileSync(path.join(ROOT, 'src/features/migration/hooks/useMigrationWorkflow.ts'), 'utf8')
    .replaceAll("import.meta.env.VITE_BROWSER_RUNTIME", "'0'")
  const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText
  const exports = {}
  const pair = { id: 'checkpoint_to_fortigate' }
  let prepares = 0, converts = 0
  const mocks = {
    react: harness.hooks,
    '../../../platform/desktop/files': {},
    '../adapters/registry': {
      availableMigrationPairs: (pairs) => pairs,
      supportsSelectiveConversion: () => true,
      async prepareUnifiedMigration(pairId, source, values) {
        prepares++
        return { pairId, fields: [{ key: 'zone', value: values.zone ?? 'LAN' }], preparedValues: { zone: values.zone ?? 'LAN' }, reviewItems: [{ disposition: 'CREATE', category: 'Objects' }, { disposition: 'CREATE', category: 'Policies' }], raw: {} }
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
  assert.equal(view.phase, 'idle')
  await view.handleConvertClick()
  view = render()
  assert.equal(view.phase, 'matching')
  assert.equal(prepares, 1)
  assert.equal(view.reviewCurrent, true)
  assert.equal(view.matchValues.zone, 'LAN')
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
  assert.equal(view.phase, 'idle')
  await view.handleConvertClick()
  view = render()
  assert.equal(prepares, 3)
  assert.equal(exports.migrationResultKey('s', 'p', 'v', ['A','B']), exports.migrationResultKey('s', 'p', 'v', ['B','A']))
  assert.notEqual(exports.migrationResultKey('s', 'p', 'v'), exports.migrationResultKey('s', 'p', 'v', []))
})


test('Convert Config exposes only offline review and mappings', () => {
  const component = readFileSync(path.join(ROOT, 'src/features/migration/UnifiedMigrationWorkflow.tsx'), 'utf8')
  const workflow = readFileSync(path.join(ROOT, 'src/features/migration/hooks/useMigrationWorkflow.ts'), 'utf8')
  for (const retired of ['MappingTransfer', 'DestinationUpload', 'Existing target configuration', 'Target & settings']) assert.ok(!component.includes(retired))
  for (const retired of ['handleTargetSource', 'activeDestination', 'targetMetadata', 'targetSource']) assert.ok(!workflow.includes(retired))
  assert.ok(!component.includes("label: 'Settings'"))
  assert.ok(component.includes("label: 'Mappings'"))
  assert.ok(component.includes("Change planning scope"))
  assert.ok(component.includes('Offline candidate only'))
  assert.ok(component.includes('MappingEditor'))
})
