import type { UnifiedConversionResult, UnifiedDownloadItem, UnifiedMatchField, UnifiedPairMeta, UnifiedResultItem } from './adapters/contracts'
import { reviewClassification } from './adapters/normalization'
import { buildConvertedSectionTables } from './migrationResultTables'
import { buildReviewPackage, manualAction } from './migrationReviewExports'
import { discardTransfer } from '../../platform/desktop/transfers'

const XLSX = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
const MAIN = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
const REL = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
const PKG = 'http://schemas.openxmlformats.org/package/2006/relationships'
const XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'

type Cell = string | number
type Sheet = { name: string; widths: number[]; rows: Cell[][] }
export type MigrationExportContext = {
  result: UnifiedConversionResult
  meta: UnifiedPairMeta
  sourceLabel: string
  sourceName: string
  targetSnapshotSupplied: boolean
  fields: UnifiedMatchField[]
  values: Record<string, string>
}

// All configuration-derived strings are literal inline strings, never formulas.
// Preserve Excel's cell limit and make shortening explicit.
function xml(value: string): string {
  return Array.from(value).filter(c => {
    const n = c.codePointAt(0)!
    return n === 9 || n === 10 || n === 13 || (n >= 32 && n <= 0xd7ff) || (n >= 0xe000 && n <= 0xfffd) || n >= 0x10000
  }).join('').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&apos;')
}
function literal(value: string): string {
  return xml(value.length > 32767 ? value.slice(0, 32730) + ' … [shortened for Excel]' : value)
}
function col(n: number): string {
  let s = ''
  for (let i = n + 1; i > 0; i = Math.floor((i - 1) / 26)) s = String.fromCharCode(65 + (i - 1) % 26) + s
  return s
}
function style(value: Cell, header: boolean): number {
  if (header) return 1
  return value === 'Ready' ? 3 : value === 'Needs input' ? 4 : value === 'Manual' ? 5 : value === 'Reference only' ? 6 : 2
}
function worksheet(sheet: Sheet): string {
  if (sheet.rows.length > 1048576) throw new Error('Migration report exceeds Excel worksheet row limit')
  const last = col(sheet.widths.length - 1) + sheet.rows.length
  const rows = sheet.rows.map((row, i) => {
    const cells = row.map((value, j) => {
      const ref = col(j) + (i + 1)
      const s = style(value, i === 0)
      return typeof value === 'number' && Number.isFinite(value)
        ? '<c r="' + ref + '" s="' + s + '"><v>' + value + '</v></c>'
        : '<c r="' + ref + '" s="' + s + '" t="inlineStr"><is><t xml:space="preserve">' + literal(String(value)) + '</t></is></c>'
    }).join('')
    const lines = Math.max(1, ...row.map((value, j) => String(value).split('\n').reduce((count, line) => count + Math.max(1, Math.ceil(line.length / Math.max(10, sheet.widths[j] - 2))), 0)))
    return '<row r="' + (i + 1) + '" ht="' + (i === 0 ? 24 : Math.min(120, Math.max(18, lines * 15))) + '" customHeight="1">' + cells + '</row>'
  }).join('')
  return XML + '<worksheet xmlns="' + MAIN + '"><dimension ref="A1:' + last + '"/><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews><sheetFormatPr defaultRowHeight="18"/><cols>' +
    sheet.widths.map((w, i) => '<col min="' + (i + 1) + '" max="' + (i + 1) + '" width="' + w + '" customWidth="1"/>').join('') +
    '</cols><sheetData>' + rows + '</sheetData><autoFilter ref="A1:' + last + '"/></worksheet>'
}
const STYLES = XML + '<styleSheet xmlns="' + MAIN + '"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="7"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>' +
  ['203B53','E2F0D9','FFF2CC','FCE4D6','E7E6E6'].map(rgb => '<fill><patternFill patternType="solid"><fgColor rgb="FF' + rgb + '"/><bgColor indexed="64"/></patternFill></fill>').join('') +
  '</fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="7"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>' +
  [2,0,3,4,5,6].map((fill, i) => '<xf numFmtId="0" fontId="' + (i === 0 ? 1 : 0) + '" fillId="' + fill + '" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>').join('') +
  '</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'

function readable(value: unknown): string {
  if (typeof value === 'string' || typeof value === 'number') return String(value)
  if (Array.isArray(value)) return value.filter(v => typeof v === 'string' || typeof v === 'number').join('; ')
  return ''
}
function evidence(item: UnifiedResultItem): string {
  const a = item.attributes ?? {}
  return [
    a.source_path && 'Source section: ' + readable(a.source_path),
    a.source_line != null && 'Line: ' + readable(a.source_line),
    a.parent_objects && 'Parent: ' + readable(a.parent_objects),
    a.usage && 'Usage: ' + readable(a.usage),
    a.known_consumers && 'Known consumers: ' + readable(a.known_consumers),
    a.technical_reasons && 'Technical reasons: ' + readable(a.technical_reasons),
  ].filter(Boolean).join('\n')
}
function mappingValue(field: UnifiedMatchField, values: Record<string,string>): string {
  const value = values[field.key] ?? field.value ?? ''
  // Mapping fields should not contain credentials, but redact if a new adapter adds one.
  return /password|passphrase|pre.shared.key|(?:^|[._-])psk(?:$|[._-])|private.key|api.key|secret|token/i.test(field.key + ' ' + field.label)
    ? (value ? '[redacted]' : '') : value
}
export function migrationReportSheets(ctx: MigrationExportContext): Sheet[] {
  const { result, meta } = ctx
  const reference = result.excludedItems.filter(item => reviewClassification(item) === 'Reference only')
  const actions = result.excludedItems.filter(item => reviewClassification(item) !== 'Reference only')
  const summary: Cell[][] = [
    ['Field', 'Value'],
    ['Source', ctx.sourceLabel], ['Source file', ctx.sourceName], ['Target', meta.targetLabel], ['Target baseline', meta.baseline],
    ['Status', result.statusLabel], ['Target snapshot supplied', ctx.targetSnapshotSupplied ? 'Yes — live validation still required' : 'No'],
    ['Scope', result.selectedCategories === undefined ? 'All eligible items' : result.selectedCategories.join(', ') + ' (selected; dependencies may also be included)'],
    ['Included items', result.convertedTotal], ['Needs input', actions.filter(item => reviewClassification(item) === 'Needs input').length],
    ['Manual', actions.filter(item => reviewClassification(item) !== 'Needs input').length], ['Reference only', reference.length],
    ['Commands / files', result.commandCount],
    ['Validation', 'Offline candidate only; do not apply without validating the target configuration and dependencies.'],
    ['Validation', 'Verify interface and zone assignments, rule order, NAT, routes, VPN authentication and traffic behavior.'],
    ['Validation', 'Review all remaining tasks, backup the target and prepare a rollback plan before activation.'],
    ...((meta.activationSteps ?? []).map(step => ['Activation guidance', step])),
    ['Report scope', 'Migration review records, not a complete source inventory. Export source inventory from Read Config if required.'],
  ]
  const mappings: Cell[][] = [['Source / setting','Scope','Field','Target value','Status']]
  for (const field of ctx.fields) {
    const value = mappingValue(field, ctx.values)
    mappings.push([field.sourceName ?? field.label, field.scope ?? '', field.label, value, value.trim() ? 'Supplied' : 'Needs input'])
  }
  const converted: Cell[][] = [['Category','Source','Target','Source scope','Status','Operation','Details']]
  // Preserve the original identities and operations; reuse the existing category
  // projections only for the engineer-facing descriptive fields.
  const byCategory = new Map<string, UnifiedResultItem[]>()
  for (const item of result.convertedItems) {
    const rows = byCategory.get(item.category) ?? []
    rows.push(item)
    byCategory.set(item.category, rows)
  }
  for (const section of buildConvertedSectionTables(result.convertedItems)) {
    const items = byCategory.get(section.category) ?? []
    section.rows.forEach((row, index) => {
      const item = items[index]
      const details = section.columns
        .filter(column => !/password|secret|private.key|credential|pre.shared.key|psk|token|api.key/i.test(column.key + ' ' + column.label))
        .map(column => column.label + ': ' + (row.cells[column.key] ?? '')).join('\n')
      converted.push([section.category, item.sourceName, item.targetName, item.scope ?? '', 'Ready', item.disposition, details])
    })
  }
  const required: Cell[][] = [['Category','Source','Scope','Target','Status','Reason','Dependencies','Required action','Owner','Progress','Remarks','Evidence']]
  for (const item of actions) required.push([item.category,item.sourceName,item.scope ?? '',item.targetName,reviewClassification(item),item.detail,
    readable(item.attributes?.dependencies),manualAction(item.detail),'','Pending','',evidence(item)])
  const refs: Cell[][] = [['Category','Source','Scope','Status','Reason','Evidence']]
  for (const item of reference) refs.push([item.category,item.sourceName,item.scope ?? '',reviewClassification(item),item.detail,evidence(item)])
  return [
    { name:'Summary', widths:[28,95], rows:summary },
    { name:'Mappings', widths:[30,18,32,40,18], rows:mappings },
    { name:'Converted', widths:[22,32,32,18,18,18,75], rows:converted },
    { name:'Action Required', widths:[22,32,18,30,18,64,40,64,20,16,40,60], rows:required },
    { name:'Reference', widths:[22,32,18,18,70,60], rows:refs },
  ]
}

export function buildMigrationWorkbook(ctx: MigrationExportContext): Blob {
  const sheets = migrationReportSheets(ctx)
  const files: Record<string, string> = {
    '[Content_Types].xml': XML + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' + sheets.map((_,i) => '<Override PartName="/xl/worksheets/sheet' + (i+1) + '.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>').join('') + '</Types>',
    '_rels/.rels': XML + '<Relationships xmlns="' + PKG + '"><Relationship Id="rId1" Type="' + REL + '/officeDocument" Target="xl/workbook.xml"/></Relationships>',
    'xl/workbook.xml': XML + '<workbook xmlns="' + MAIN + '" xmlns:r="' + REL + '"><bookViews><workbookView activeTab="0"/></bookViews><sheets>' + sheets.map((sheet,i) => '<sheet name="' + xml(sheet.name) + '" sheetId="' + (i+1) + '" r:id="rId' + (i+1) + '"/>').join('') + '</sheets></workbook>',
    'xl/_rels/workbook.xml.rels': XML + '<Relationships xmlns="' + PKG + '">' + sheets.map((_,i) => '<Relationship Id="rId' + (i+1) + '" Type="' + REL + '/worksheet" Target="worksheets/sheet' + (i+1) + '.xml"/>').join('') + '<Relationship Id="rId' + (sheets.length+1) + '" Type="' + REL + '/styles" Target="styles.xml"/></Relationships>',
    'xl/styles.xml': STYLES,
  }
  sheets.forEach((sheet,i) => { files['xl/worksheets/sheet' + (i+1) + '.xml'] = worksheet(sheet) })
  return buildReviewPackage(files, XLSX)
}

function suffix(result: UnifiedConversionResult): string {
  return (result.selectedCategories !== undefined ? '_SELECTED' : '') + (result.status === 'PARTIAL' ? '_PARTIAL' : result.status === 'NO_CHANGES' ? '_NO_CHANGES' : '')
}
export function migrationExportStem(result: UnifiedConversionResult): string {
  return 'migration_' + result.pairId.replace(/[^a-zA-Z0-9_-]/g, '_') + suffix(result)
}
export function configurationExport(result: UnifiedConversionResult): UnifiedDownloadItem | undefined {
  if (result.status === 'NO_CHANGES' || result.commandCount <= 0 || !result.commandPreview.trim()) return undefined
  const original = result.downloads.find(item => item.primary) ?? result.downloads.find(item => item.id === 'commands') ?? result.downloads[0]
  if (!original) return undefined
  const extension = original.filename.match(/\.[a-zA-Z0-9]+$/)?.[0]
  if (!extension) return undefined
  return { ...original, id: 'configuration', label: 'Configuration', filename: migrationExportStem(result) + extension }
}

export async function buildMigrationPackage(ctx: MigrationExportContext): Promise<Blob> {
  const config = configurationExport(ctx.result)
  if (!config) throw new Error('No generated configuration is available; export the Migration Report instead.')
  const workbook = buildMigrationWorkbook(ctx)
  const native = await config.download(true)
  if ('token' in native) {
    await discardTransfer(native.token)
    throw new Error('Could not retrieve configuration bytes. Export Configuration and Migration Report separately.')
  }
  if (!native.size) throw new Error('Configuration download is empty')
  if (native.size + workbook.size > 63 * 1024 * 1024) throw new Error('Migration package exceeds the size limit; export Configuration and Migration Report separately.')
  const readme = [
    'OFFLINE MIGRATION CANDIDATE — NOT A DEPLOYMENT APPROVAL', ctx.sourceLabel + ' -> ' + ctx.meta.targetLabel,
    ctx.result.statusLabel, 'Target baseline: ' + ctx.meta.baseline,
    'Scope: ' + (ctx.result.selectedCategories?.join(', ') ?? 'All eligible items'),
    '1. Read Migration_Report.xlsx, especially Action Required and Summary.',
    '2. Configuration/' + config.filename + ' contains the native output. If it is a ZIP, extract it as a unit and preserve its original files, bindings and execution order.',
    '3. Validate against the destination, complete outstanding tasks, backup and prepare rollback before applying any configuration.',
    ...(ctx.meta.activationSteps ?? []),
    'The package may contain sensitive network configuration. Store and share it securely.',
  ].join('\n') + '\n'
  return buildReviewPackage({
    'README.txt': readme,
    ['Configuration/' + config.filename]: await native.arrayBuffer(),
    'Migration_Report.xlsx': await workbook.arrayBuffer(),
  })
}
