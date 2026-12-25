import { cellSummary, safeValue, type ReportRow } from './reportFormatting.ts'
import { addressKindLabel } from './objects/objectTypes.ts'

export function csvEscape(val: unknown): string {
  let s = val == null ? '' : typeof val === 'object' ? cellSummary(val) : String(val)
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
  if (/[",\n\r]/.test(s)) {
    return '"' + s.replace(/"/g, '""') + '"'
  }
  return s
}

export function csvCell(row: ReportRow, column: string): string {
  if (column === 'address_kind') return csvEscape(addressKindLabel(row))
  const value = row[column]
  if (typeof row.source_plane === 'string' && /^fmc-backup(?:$|-)/.test(row.source_plane)) {
    const safe = safeValue(value, column)
    return csvEscape(safe != null && typeof safe === 'object' ? JSON.stringify(safe) : safe)
  }
  if (column.startsWith('topology_') && value != null && typeof value === 'object') {
    return csvEscape(JSON.stringify(value))
  }
  return csvEscape(value)
}

export function writeCsvRows(
  columns: string[],
  rows: ReportRow[],
  filename: string,
  headerLookup: (col: string) => string = (col) => col,
) {
  if (typeof document === 'undefined' || typeof Blob === 'undefined') return
  const lines = [columns.map((c) => csvEscape(headerLookup(c))).join(',')]
  for (const r of rows) {
    lines.push(columns.map((c) => csvCell(r, c)).join(','))
  }
  const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename || 'export.csv'
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
