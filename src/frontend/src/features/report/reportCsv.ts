import { cellSummary, type ReportRow } from './reportFormatting.ts'

export function csvEscape(val: unknown): string {
  let s = val == null ? '' : typeof val === 'object' ? cellSummary(val) : String(val)
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
  if (/[",\n\r]/.test(s)) {
    return '"' + s.replace(/"/g, '""') + '"'
  }
  return s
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
    lines.push(columns.map((c) => {
      const value = r[c]
      if (c.startsWith('topology_') && value != null && typeof value === 'object') {
        return csvEscape(JSON.stringify(value))
      }
      return csvEscape(value)
    }).join(','))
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
