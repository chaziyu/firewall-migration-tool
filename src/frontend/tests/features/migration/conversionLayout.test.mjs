import test from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from '../../support/viteTestServer.mjs'

const vite = createSharedVite()
test.before(vite.beforeHook)
test.after(vite.afterHook)

const meta = { id: 'fortigate_to_palo_alto', sourceVendor: 'fortigate', targetVendor: 'palo_alto', targetLabel: 'Palo Alto PAN-OS', baseline: '11.1', format: '.set' }
const prepared = { pairId: meta.id, targetLabel: meta.targetLabel, fields: [], scopeFamilies: [{ family: 'address', label: 'Addresses', ready: 2, needsMapping: 1, manual: 3, total: 6 }], readyCount: 2, blockedCount: 1, manualCount: 3, totalCount: 6, raw: null }

test('compact summary hides category breakdown by default', async () => {
  const { ScopeSummary } = await vite.load('/src/features/migration/components/ScopeSummary.tsx')
  const html = renderToStaticMarkup(createElement(ScopeSummary, { prepared, compact: true, showBreakdown: true, onToggleBreakdown() {} }))
  assert.ok(html.includes('Conversion summary'))
  assert.ok(html.includes('Ready'))
  assert.ok(html.includes('Manual') && html.includes('Reference only'))
  assert.ok(!html.includes('<table'))
  assert.ok(!html.includes('Addresses'))
})

test('conversion primary action preserves revalidation and missing-input gates', async () => {
  const { PairSelection } = await vite.load('/src/features/migration/components/PairSelection.tsx')
  const render = overrides => renderToStaticMarkup(createElement(PairSelection, {
    activeMeta: meta, activePairId: meta.id, sourceLabel: 'FortiGate', availablePairs: [meta], hasSidebarSlot: true,
    phase: 'matching', prepared, missingCount: 0, reviewCurrent: true, onSelectPair() {}, onConvertClick() {}, ...overrides,
  }))
  assert.ok(render({}).includes('Generate config'))
  assert.ok(render({ resultCurrent: true }).includes('View results'))
  assert.ok(render({ resultCurrent: true, reviewCurrent: false }).includes('Revalidate mappings'))
  assert.ok(render({ missingCount: 1 }).includes('disabled=""'))
  assert.ok(render({ selectedCategories: [] }).includes('disabled=""'))
  assert.ok(render({ reviewCurrent: false }).includes('Revalidate mappings'))
  assert.ok(!render({ showAction: false }).includes('Generate config'))
})

test('result config view keeps exact preview and secondary exports accessible', async () => {
  const { ConversionResults } = await vite.load('/src/features/migration/components/ConversionResults.tsx')
  const result = { pairId: meta.id, status: 'PARTIAL', statusLabel: 'Partial candidate', convertedTotal: 2, excludedCount: 1, commandCount: 1,
    convertedItems: [], excludedItems: [{ category: 'VPN', family: 'vpn', sourceName: 'example', disposition: 'MANUAL', detail: 'Review' }],
    excludedReasons: [], commandPreview: 'set address example ip-netmask 192.0.2.1', downloads: [{ id: 'native', label: 'Download SET', primary: true, filename: 'example.set' }] }
  const html = renderToStaticMarkup(createElement(ConversionResults, {
    activePairId: meta.id, activeMeta: meta, prepared, result, downloadingId: null, copiedOutput: false, resultTab: 'config',
    convertedSections: [], activeSection: null, filteredSectionRows: [], excludedItems: result.excludedItems, excludedCategories: [], filteredExcludedItems: [],
    resultSearch: '', resultCategory: '', onSwitchResultTab() {}, onSelectSectionCategory() {}, onResultSearchChange() {}, onResultCategoryChange() {},
    onExport() {}, onEditMappings() {}, onCopyPreview() {},
  }))
  for (const value of ['Generated config', 'Export', 'Configuration (.set)', 'Migration Report (.xlsx)', 'Migration Package (.zip)', 'Find next', result.commandPreview]) assert.ok(html.includes(value), value)
  for (const value of ['More exports', 'HTML report', 'Review package', 'Review records (.csv)']) assert.ok(!html.includes(value), value)
  assert.ok(!html.includes('Conversion metrics'))
})


test('planned review shares table and toolbar, keeps scope selection separate', async () => {
  const { MigrationPlanReview } = await vite.load('/src/features/migration/components/MigrationPlanReview.tsx')
  const items = [
    { sourceName: 'ready-address', targetName: 'target', category: 'Addresses', family: 'address', disposition: 'CREATE', detail: '' },
    { sourceName: 'blocked-address', targetName: 'target', category: 'Addresses', family: 'address', disposition: 'NEEDS_INPUT', detail: 'Review target', attributes: { dependencies: ['interface-a'] } },
    { sourceName: 'source-hardware', targetName: '—', category: 'System', family: 'source_section', disposition: 'UNSUPPORTED', reviewClassification: 'Reference only', detail: 'Platform-specific hardware' },
  ]
  const props = { items, reviewCurrent: true, selectiveAvailable: true, onSelectCategories() {}, onExportCsv() {} }
  const review = renderToStaticMarkup(createElement(MigrationPlanReview, { ...props, section: 'items' }))
  assert.ok(review.includes('data-shared-table="true"'))
  assert.ok(review.includes('blocked-address') && !review.includes('ready-address') && !review.includes('source-hardware'))
  assert.ok(review.includes('Action required') && review.includes('All categories'))
  assert.ok(review.includes('aria-label="Download planned review CSV"'))
  const stale = renderToStaticMarkup(createElement(MigrationPlanReview, { ...props, section: 'items', reviewCurrent: false }))
  assert.match(stale, /<button[^>]*aria-label="Download planned review CSV"[^>]*disabled=""/)
  assert.ok(!review.includes('Settings / dependencies') && !review.includes('Previous'))
  const scope = renderToStaticMarkup(createElement(MigrationPlanReview, { ...props, section: 'scope', selectedCategories: [] }))
  assert.ok(scope.includes('Conversion scope') && scope.includes('Select categories') && scope.includes('Addresses (1)'))
  assert.ok(!scope.includes('data-shared-table'))
  assert.ok(!scope.includes('Download planned review CSV'))
})

test('mapping editor shares table while retaining controlled inputs', async () => {
  const { MappingEditor } = await vite.load('/src/features/migration/components/MappingEditor.tsx')
  const field = { key: 'if1', label: 'Target interface', value: 'ethernet1/1', groupKind: 'mapping', fieldRole: 'target_interface' }
  const row = { id: 'row1', sourceName: 'port1', fields: { target_interface: field } }
  const html = renderToStaticMarkup(createElement(MappingEditor, {
    section: 'mappings', prepared: { ...prepared, fields: [field] }, globalFields: [], mappingColumns: [{ role: 'target_interface', label: 'Target interface' }],
    mappingRows: [row], filteredRows: [row], hasScopeColumn: false, matchValues: { if1: field.value }, initialAutoValues: { if1: field.value },
    missingCount: 0, editedCount: 0, rowCounts: { total: 1, missing: 0, edited: 0 }, searchQuery: '', rowFilter: 'all',
    onSearchChange() {}, onRowFilterChange() {}, onFieldChange() {}, onResetDefaults() {}, onClearFilters() {},
  }))
  assert.ok(html.includes('data-shared-table="true"') && html.includes('value="ethernet1/1"'))
  assert.ok(html.includes('aria-label="Mapping status"'))
})


test('final review CSV is available only in review records', async () => {
  const { ConversionResults } = await vite.load('/src/features/migration/components/ConversionResults.tsx')
  const item = { category: 'VPN', family: 'vpn', sourceName: 'blocked-vpn', targetName: '', disposition: 'MANUAL', detail: 'Review VPN' }
  const result = { pairId: meta.id, status: 'PARTIAL', statusLabel: 'Partial candidate', convertedTotal: 0, excludedCount: 1, commandCount: 0, convertedItems: [], excludedItems: [item], excludedReasons: [], commandPreview: '', downloads: [] }
  const props = {
    activePairId: meta.id, activeMeta: meta, prepared, result, downloadingId: null, copiedOutput: false,
    convertedSections: [], activeSection: null, filteredSectionRows: [], excludedItems: [item], excludedCategories: ['VPN'], filteredExcludedItems: [item],
    resultSearch: '', resultCategory: '', onSwitchResultTab() {}, onSelectSectionCategory() {}, onResultSearchChange() {}, onResultCategoryChange() {},
    onExport() {}, onExportCsv() {}, onEditMappings() {}, onCopyPreview() {},
  }
  const review = renderToStaticMarkup(createElement(ConversionResults, { ...props, resultTab: 'excluded' }))
  assert.ok(review.includes('aria-label="Download final review CSV"'))
  assert.ok(!renderToStaticMarkup(createElement(ConversionResults, { ...props, resultTab: 'config' })).includes('Download final review CSV'))
  const empty = renderToStaticMarkup(createElement(ConversionResults, { ...props, resultTab: 'excluded', filteredExcludedItems: [] }))
  assert.match(empty, /<button[^>]*aria-label="Download final review CSV"[^>]*disabled=""/)
})

test('converted policy and NAT tables never invent selectors or render interface flags as IPs', async () => {
  const { buildConvertedSectionTables } = await vite.load('/src/features/migration/migrationResultTables.ts')
  const item = (category, name, attributes) => ({category, family:category, sourceName:name, targetName:name, disposition:'CREATE', attributes})
  const [policies, nat] = buildConvertedSectionTables([
    item('Policies','disabled',{sources:['any'], action:'allow', disabled:true, source_policy_id:21}),
    item('NAT','interface',{source_interface_address:true,to_interface:'ethernet1/1'}),
    item('NAT','dnat',{source_interface_address:false,destination_translated_address:'10.0.0.10',destination_translated_port:443}),
    item('NAT','no-snat',{no_source_translation:true}),
  ])
  assert.equal(policies.rows[0].cells.source_addr,'any')
  assert.equal(policies.rows[0].cells.dest_addr,'Not specified')
  assert.equal(policies.rows[0].cells.state,'Disabled')
  assert.equal(policies.rows[0].cells.source_id,'21')
  assert.equal(nat.rows[0].cells.translated,'Src: Interface IP (ethernet1/1)')
  assert.equal(nat.rows[1].cells.translated,'Dst: 10.0.0.10:443')
  assert.equal(nat.rows[1].cells.type,'DNAT')
  assert.equal(nat.rows[2].cells.type,'No SNAT')
})
