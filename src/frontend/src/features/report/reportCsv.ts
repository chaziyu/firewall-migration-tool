import { cellSummary, safeValue, coverageStatusLabel, isCoverageSection, type ReportRow } from './reportFormatting.ts'
import { addressKindLabel } from './objects/objectTypes.ts'

export function csvEscape(val: unknown): string {
  let s = val == null ? '' : typeof val === 'object' ? cellSummary(val) : String(val)
  if (/^\s*[=+\-@]|^[\t\r\n]/.test(s)) s = `'${s}`
  if (/[",\n\r]/.test(s)) {
    return '"' + s.replace(/"/g, '""') + '"'
  }
  return s
}

export function csvCell(row: ReportRow, column: string, subsection = ''): string {
  if (column === 'address_kind') return csvEscape(addressKindLabel(row))
  const value = row[column]
  if (value != null && (column === 'extraction_status' || isCoverageSection(subsection) && column === 'status')) return csvEscape(coverageStatusLabel(value))
  const safe = safeValue(value, column)
  return csvEscape(safe != null && typeof safe === 'object' ? JSON.stringify(safe) : safe)
}

export function writeCsvRows(
  columns: string[],
  rows: ReportRow[],
  filename: string,
  headerLookup: (col: string) => string = (col) => col,
  subsection = '',
) {
  if (typeof document === 'undefined' || typeof Blob === 'undefined') return
  const lines = [columns.map((c) => csvEscape(headerLookup(c))).join(',')]
  for (const r of rows) {
    lines.push(columns.map((c) => csvCell(r, c, subsection)).join(','))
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
