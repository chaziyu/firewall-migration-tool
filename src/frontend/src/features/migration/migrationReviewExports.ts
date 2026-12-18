import { reviewClassification } from './adapters/normalization'
import type { UnifiedResultItem } from './adapters/contracts'

function csvCell(value: unknown): string {
  let text = String(value ?? '')
  // Prevent formula execution when the report is opened in Excel.
  if (/^[\s]*[=+\-@]/.test(text) || /^[\t\r\n]/.test(text)) text = "'" + text
  return '"' + text.replaceAll('"', '""') + '"'
}

export function manualAction(detail: string): string {
  if (detail.includes('MANUAL_PSK_REQUIRED')) return 'Supply the approved pre-shared key securely on the target; verify both peers.'
  if (detail.includes('ACTIVE_OR_UNKNOWN_NAT_UNSUPPORTED')) return 'Review NAT translation, order and dependent policies; recreate and validate before activation.'
  if (detail.includes('EXISTING_TARGET_POLICY_INSERTION_NOT_PROVEN')) return 'Review destination policy order and insertion point; do not enable until proven.'
  if (detail.includes('UNVERIFIED_CAPABILITY')) return 'Verify target firmware capability and behavior before application.'
  if (detail.includes('NAT_SERVICE_TRANSLATION_UNSUPPORTED')) return 'Review service/port translation and dependent policy matches; recreate and validate manually.'
  return 'Review the technical reason and dependencies; configure or resolve manually before applying dependent traffic changes.'
}

export function buildManualTasksCsv(items: UnifiedResultItem[]): string {
  const rows = [['Category', 'Source', 'Scope', 'Target', 'Status', 'Technical disposition', 'Reasons', 'Dependencies', 'Suggested next action', 'Technical evidence']]
  for (const item of items) {
    rows.push([item.category, item.sourceName, item.scope ?? '', item.targetName, reviewClassification(item), item.disposition, item.detail,
      Array.isArray(item.attributes?.dependencies) ? item.attributes.dependencies.join('; ') : '', reviewClassification(item) === 'Reference only' ? 'Retain source evidence; review optional target customization if applicable.' : manualAction(item.detail), JSON.stringify(item.attributes ?? {})])
  }
  return '\uFEFF' + rows.map((row) => row.map(csvCell).join(',')).join('\r\n') + '\r\n'
}

/** Lightweight review export: keep the original rows, not grouped table summaries.
 * Deliberately omit arbitrary configuration attributes and candidate commands.
 */
export function buildReviewRecordsCsv(items: readonly UnifiedResultItem[]): string {
  const header = ['Category', 'Family', 'Source', 'Scope', 'Target', 'Status', 'Technical disposition', 'Reason', 'Reason codes / details', 'Dependencies', 'Suggested next action']
  const lines = [header.map(csvCell).join(',')]
  const stringList = (value: unknown) => Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string').join('; ') : ''
  for (const item of items) {
    const status = reviewClassification(item)
    const action = status === 'Ready' ? 'Validate the candidate against the target before applying.'
      : status === 'Reference only' ? 'Retain source evidence; review optional target customization if applicable.'
      : manualAction(item.detail)
    lines.push([item.category, item.family, item.sourceName, item.scope ?? '', item.targetName, status, item.disposition, item.detail,
      stringList(item.attributes?.technical_reasons), stringList(item.attributes?.dependencies), action].map(csvCell).join(','))
  }
  return '\uFEFF' + lines.join('\r\n') + '\r\n'
}

/** Bounded stored ZIP for report and package composition. Native bundle bytes remain untouched. */
export function buildReviewPackage(files: Record<string, string | ArrayBuffer>, mimetype = 'application/zip'): Blob {
  const encoder = new TextEncoder()
  const chunks: ArrayBuffer[] = []
  const directory: ArrayBuffer[] = []
  let offset = 0
  let directorySize = 0
  const table = new Uint32Array(256)
  for (let i = 0; i < 256; i++) {
    let crc = i
    for (let bit = 0; bit < 8; bit++) crc = (crc & 1) ? (0xedb88320 ^ (crc >>> 1)) : (crc >>> 1)
    table[i] = crc >>> 0
  }
  const crc32 = (data: Uint8Array) => {
    let crc = 0xffffffff
    for (const byte of data) crc = table[(crc ^ byte) & 255] ^ (crc >>> 8)
    return (crc ^ 0xffffffff) >>> 0
  }
  const entries = Object.entries(files)
  if (!entries.length || entries.length > 32) throw new Error('Invalid review package file count')
  for (const [name, content] of entries) {
    if (name.split('/').some(segment => !/^[a-zA-Z0-9_ .\-\[\]]+$/.test(segment) || segment === '.' || segment === '..' || !segment.trim())) throw new Error('Invalid review package filename')
    const path = encoder.encode(name)
    const data = typeof content === 'string' ? encoder.encode(content) : new Uint8Array(content)
    if (offset + data.byteLength > 64 * 1024 * 1024) throw new Error('Review package exceeds 64 MiB; download the reports separately')
    const crc = crc32(data)
    const local = new ArrayBuffer(30 + path.length)
    const view = new DataView(local)
    view.setUint32(0, 0x04034b50, true); view.setUint16(4, 20, true); view.setUint16(6, 0x0800, true)
    view.setUint16(12, 33, true); view.setUint32(14, crc, true)
    view.setUint32(18, data.length, true); view.setUint32(22, data.length, true); view.setUint16(26, path.length, true)
    new Uint8Array(local, 30).set(path)
    const central = new ArrayBuffer(46 + path.length)
    const cv = new DataView(central)
    cv.setUint32(0, 0x02014b50, true); cv.setUint16(4, 20, true); cv.setUint16(6, 20, true); cv.setUint16(8, 0x0800, true)
    cv.setUint16(14, 33, true); cv.setUint32(16, crc, true)
    cv.setUint32(20, data.length, true); cv.setUint32(24, data.length, true); cv.setUint16(28, path.length, true)
    cv.setUint32(42, offset, true)
    new Uint8Array(central, 46).set(path)
    const body = new ArrayBuffer(data.length)
    new Uint8Array(body).set(data)
    chunks.push(local, body); directory.push(central)
    offset += local.byteLength + body.byteLength; directorySize += central.byteLength
  }
  const end = new ArrayBuffer(22)
  const ev = new DataView(end)
  ev.setUint32(0, 0x06054b50, true); ev.setUint16(8, entries.length, true); ev.setUint16(10, entries.length, true)
  ev.setUint32(12, directorySize, true); ev.setUint32(16, offset, true)
  return new Blob([...chunks, ...directory, end], { type: mimetype })
}
