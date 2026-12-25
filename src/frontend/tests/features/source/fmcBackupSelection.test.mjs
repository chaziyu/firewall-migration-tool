import test from 'node:test'
import assert from 'node:assert/strict'
import * as jsxRuntime from 'react/jsx-runtime'
import { readFileSync } from 'node:fs'
import ts from 'typescript'
import { archivedHaGroups, recommended } from '../../../src/features/source/fmcBackupCatalog.ts'

function createHookHarness() {
  let cursor = 0
  const slots = []
  return {
    resetCursor() { cursor = 0 },
    hooks: {
      useRef(value) { const i = cursor++; return slots[i] ??= { current: value } },
      useMemo(factory) { const i = cursor++; return slots[i] ??= factory() },
    },
  }
}

function loadCjs(path, imports) {
  const source = readFileSync(new URL(path, new URL('../../../', import.meta.url)), 'utf8')
  const code = ts.transpileModule(source, { compilerOptions: {
    module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022,
  } }).outputText
  const exports = {}
  new Function('require', 'exports', code)(name => {
    assert.ok(name in imports, name)
    return imports[name]
  }, exports)
  return exports
}

function nodes(element) {
  if (Array.isArray(element)) return element.flatMap(nodes)
  if (!element || typeof element !== 'object') return []
  return [element, ...nodes(element.props?.children)]
}

const membership = { primary_uuid: 'a', secondary_uuids: ['b'] }
const row = (archive_id, uuid, extra = {}) => ({
  archive_id, revision: '1', has_deployment: true, profile_status: 'PROFILED',
  device_uuid_candidate: uuid, device_identity_status: 'CANDIDATE',
  archived_ha_membership: membership, cli_candidates: [], mapped_rules: 1, ...extra,
})

test('recommend newest usable deployment, falling back to a deployment', () => {
  const older = row('1', 'a', { revision: '2', snapshot_epoch_ms: 20 })
  const newer = row('1', 'a', { revision: '3', snapshot_epoch_ms: 30, mapped_rules: 0 })
  assert.equal(recommended([newer, older]), older)
  assert.equal(recommended([{ ...newer, has_deployment: false }, { ...older, mapped_rules: 0 }]).revision, '2')
})

test('metadata-only discovery recommends newest revision with source records', () => {
  const older = row('1', 'a', { revision: '2', snapshot_epoch_ms: 20 })
  const newer = row('1', 'a', { revision: '3', snapshot_epoch_ms: 30, mapped_rules: undefined,
    source_rules: 5, profile_scope: 'METADATA_ONLY' })
  assert.equal(recommended([newer, older]), newer)
})

test('catalog-only discovery recommends newest deployment without counts', () => {
  const older = row('1', 'a', { revision: '2', snapshot_epoch_ms: 20 })
  const newer = row('1', 'a', { revision: '3', snapshot_epoch_ms: 30,
    profile_scope: 'CATALOG_ONLY', mapped_rules: undefined })
  assert.equal(recommended([older, newer]), newer)
  assert.equal(recommended([older, { ...newer, has_deployment: false }]), older)
})

test('group only unique corroborated archived HA members', () => {
  const a = row('1', 'a')
  const b = row('2', 'b')
  assert.deepEqual(archivedHaGroups([a, b]).get('a'), [a, b])
  assert.equal(archivedHaGroups([a]).size, 0)
  assert.equal(archivedHaGroups([a, b, row('3', 'b', { device_identity_status: 'CONFLICT' })]).size, 0)
  assert.equal(archivedHaGroups([a, { ...b, archived_ha_membership: null }]).size, 0)
})

test('selection reads clicked revision and keeps evidence columns optional', async () => {
  const harness = createHookHarness()
  const Table = () => null
  const Button = () => null
  const { FmcBackupSelection } = loadCjs('src/features/source/FmcBackupSelection.tsx', {
    react: harness.hooks, 'react/jsx-runtime': jsxRuntime,
    '../../components/common/Button': { Button },
    '../../components/common/DataTable': { DataTable: Table },
    '../../components/templates/FilterToolbar': { FilterToolbar: 'FilterToolbar' },
    '../../components/templates/ToolbarDisclosure': { ToolbarDisclosure: 'ToolbarDisclosure' },
    './fmcBackupCatalog': { archivedHaGroups, recommended, available: r => Boolean(r.mapped_rules) },
  })
  let selection = null
  const reads = []
  const catalog = { backup_id: 'test', archive_groups: 2, revisions: [row('1', 'a'), row('2', 'b', { has_deployment: false })] }
  const props = { catalog, onChange: next => { selection = next }, onSelect: async (...args) => { reads.push(args) }, loading: false }
  const render = () => { harness.resetCursor(); return nodes(FmcBackupSelection({ ...props, selection })) }
  const initial = render()
  assert.ok(initial.some(node => node.type === 'FilterToolbar'))
  assert.ok(initial.some(node => node.type === 'ToolbarDisclosure' || node.props?.filters?.type === 'ToolbarDisclosure'))
  assert.ok(initial.some(node => node.type === Button && node.props.children === 'Read Config' && node.props.size === 'compact'))
  assert.ok(!JSON.stringify(initial).includes('Archived identities and deployment state'))
  let table = initial.find(node => node.type === Table)
  assert.equal(table.props.columns.some(col => col.key === 'objects'), false)
  table.props.onRowClick(catalog.revisions[0])
  table = render().find(node => node.type === Table)
  assert.equal(selection.device, '1')
  table.props.onRowDoubleClick(catalog.revisions[1])
  assert.deepEqual(reads, [])
  table.props.onRowDoubleClick(catalog.revisions[0])
  await Promise.resolve()
  assert.deepEqual(reads, [['1', '1', undefined]])
})
