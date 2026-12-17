import test from 'node:test'
import assert from 'node:assert/strict'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
test.before(vite.beforeHook)
test.after(vite.afterHook)

// The exporter uses stored ZIP members. Inspect the actual bytes, not just names.
function members(buffer) {
  const bytes = new Uint8Array(buffer)
  const view = new DataView(buffer)
  const decoder = new TextDecoder()
  const result = new Map()
  let offset = 0
  while (offset + 30 <= bytes.length && view.getUint32(offset, true) === 0x04034b50) {
    assert.equal(view.getUint16(offset + 8, true), 0)
    const len = view.getUint32(offset + 18, true)
    const nameLength = view.getUint16(offset + 26, true)
    const extra = view.getUint16(offset + 28, true)
    const name = decoder.decode(bytes.subarray(offset+30, offset+30+nameLength))
    const start = offset + 30 + nameLength + extra
    result.set(name, bytes.slice(start, start + len))
    offset = start + len
  }
  return result
}
const text = (bytes) => new TextDecoder().decode(bytes)
const item = (sourceName, disposition, reviewClassification) => ({
  category: 'Objects', family: 'address', sourceName, targetName: 'target', scope: 'root',
  disposition, detail: 'Review <source> & target', reviewClassification, attributes: { dependencies: ['interface1'], source_line: 12 },
})
const ctx = (download = async () => new Blob(['set example\n'])) => ({
  sourceLabel: 'FortiGate', sourceName: 'backup.conf', targetSnapshotSupplied: false,
  meta: { targetLabel: 'Palo Alto', baseline: 'PAN-OS 11.1', activationSteps: ['Validate config'] },
  fields: [{ key:'target_interface', label:'Target port', sourceName:'port1', value:'ethernet1/1' },
           { key:'vpn.psk', label:'Pre-shared key', value:'sensitive-mapping-value' }],
  values: {},
  result: { pairId:'fortigate_to_palo_alto', status:'PARTIAL', statusLabel:'Partial candidate', commandCount:1,
    commandPreview:'set example\n', convertedTotal:1, excludedCount:2,
    convertedItems:[item('=SUM(1,2)', 'CREATE', 'Ready')], excludedItems:[item('blocked','BLOCK','Manual'), item('hardware','UNSUPPORTED','Reference only')],
    downloads:[{ id:'commands', label:'Download .set', filename:'palo_alto_config.set', primary:true, download }] },
})

test('workbook contains five filtered, frozen worksheets with literal text and separated tasks', async () => {
  const { buildMigrationWorkbook, migrationReportSheets } = await vite.load('/src/features/migration/migrationWorkbook.ts')
  const context = ctx()
  const blob = buildMigrationWorkbook(context)
  assert.equal(blob.type, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
  const entries = members(await blob.arrayBuffer())
  assert.ok(entries.has('[Content_Types].xml'))
  const workbook = text(entries.get('xl/workbook.xml'))
  for (const name of ['Summary','Mappings','Converted','Action Required','Reference']) assert.ok(workbook.includes('name="' + name + '"'))
  const sheets = migrationReportSheets(context)
  assert.equal(sheets[2].rows[1][1], '=SUM(1,2)')
  assert.equal(sheets[3].rows[1][1], 'blocked')
  assert.equal(sheets[4].rows[1][1], 'hardware')
  assert.ok(sheets[3].rows[0].includes('Owner') && sheets[3].rows[0].includes('Progress') && sheets[3].rows[0].includes('Remarks'))
  for (let i = 1; i <= 5; i++) {
    const sheet = text(entries.get('xl/worksheets/sheet' + i + '.xml'))
    assert.ok(sheet.includes('state="frozen"') && sheet.includes('<autoFilter'))
    assert.ok(!sheet.includes('<f>'))
    assert.ok(!sheet.includes('sensitive-mapping-value'))
  }
  assert.ok(text(entries.get('xl/worksheets/sheet3.xml')).includes('=SUM(1,2)'))
  assert.ok(text(entries.get('xl/worksheets/sheet4.xml')).includes('Review &lt;source&gt; &amp; target'))
})
test('migration package includes exact native bytes, Excel and instructions only', async () => {
  const { buildMigrationPackage, configurationExport, migrationExportStem } = await vite.load('/src/features/migration/migrationWorkbook.ts')
  let requestedBytes = false
  const context = ctx(async (asBlob) => { requestedBytes = asBlob; return new Blob(['set example\n']) })
  assert.equal(configurationExport(context.result).filename, 'migration_fortigate_to_palo_alto_PARTIAL.set')
  assert.equal(migrationExportStem({...context.result, selectedCategories:['Objects']}), 'migration_fortigate_to_palo_alto_SELECTED_PARTIAL')
  const entries = members(await (await buildMigrationPackage(context)).arrayBuffer())
  assert.equal(requestedBytes, true)
  assert.deepEqual([...entries.keys()], ['README.txt','Configuration/migration_fortigate_to_palo_alto_PARTIAL.set','Migration_Report.xlsx'])
  assert.equal(text(entries.get('Configuration/migration_fortigate_to_palo_alto_PARTIAL.set')), 'set example\n')
  assert.ok(text(entries.get('README.txt')).includes('OFFLINE MIGRATION CANDIDATE'))
  context.result.status = 'NO_CHANGES'
  assert.equal(configurationExport(context.result), undefined)
  await assert.rejects(buildMigrationPackage(context), /No generated configuration/)
})

test('multi-file vendor archive is embedded unchanged, not reconstructed from the preview', async () => {
  const { buildMigrationPackage } = await vite.load('/src/features/migration/migrationWorkbook.ts')
  const { buildReviewPackage } = await vite.load('/src/features/migration/migrationReviewExports.ts')
  const native = buildReviewPackage({'bindings.json':'{}','management.sh':'echo example','gaia.clish':'example'})
  const context = ctx(async () => native)
  context.result.pairId = 'fortigate_to_checkpoint'
  context.result.downloads[0].filename = 'native.zip'
  const entries = members(await (await buildMigrationPackage(context)).arrayBuffer())
  assert.deepEqual(entries.get('Configuration/migration_fortigate_to_checkpoint_PARTIAL.zip'), new Uint8Array(await native.arrayBuffer()))
})
