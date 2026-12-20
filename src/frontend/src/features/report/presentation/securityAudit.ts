import type { CertificateRow } from '../../source/types'

export function certStatusBadge(status: string): 'deny' | 'warn' | 'allow' | 'muted' {
  if (status === 'Expired') return 'deny'
  if (status === 'Expiring Soon') return 'warn'
  if (status === 'Valid') return 'allow'
  return 'muted'
}

export function auditSeverityBadge(severity: string): 'deny' | 'warn' | 'info' {
  if (severity === 'High' || severity === 'Critical') return 'deny'
  if (severity === 'Medium' || severity === 'Warning') return 'warn'
  return 'info'
}

const CERT_STATUS_PRIORITY: Record<string, number> = {
  Expired: 0,
  'Expiring Soon': 1,
  Valid: 2,
}

export function sortCertificates(rows: CertificateRow[]): CertificateRow[] {
  return rows.toSorted((a, b) => {
    const pa = CERT_STATUS_PRIORITY[a.status] ?? 3
    const pb = CERT_STATUS_PRIORITY[b.status] ?? 3
    if (pa !== pb) return pa - pb
    const da = Number(a.days_left)
    const db = Number(b.days_left)
    const aValid = a.days_left !== '' && Number.isFinite(da)
    const bValid = b.days_left !== '' && Number.isFinite(db)
    if (aValid && bValid && da !== db) return da - db
    return String(a.name ?? '').localeCompare(String(b.name ?? ''))
  })
}
