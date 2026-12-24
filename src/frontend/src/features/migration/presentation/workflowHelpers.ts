import type { UnifiedMappingRow, UnifiedMatchField, UnifiedResultItem } from '../adapters/contracts'

export type RowFilter = 'all' | 'missing' | 'edited'
export type ResultTab = 'converted' | 'excluded' | 'config'

export function isFieldEdited(
  field: UnifiedMatchField,
  matchValues: Record<string, string>,
  initialAutoValues: Record<string, string>,
): boolean {
  const current = (matchValues[field.key] ?? '').trim()
  const initial = (initialAutoValues[field.key] ?? '').trim()
  return current !== initial
}

export function rowFields(row: UnifiedMappingRow): UnifiedMatchField[] {
  return Object.values(row.fields).filter((field): field is UnifiedMatchField => Boolean(field))
}

export function actionBadgeVariant(value: string): 'allow' | 'deny' | 'info' {
  const lower = value.trim().toLowerCase()
  if (lower === 'allow' || lower === 'permit' || lower === 'accept') return 'allow'
  if (lower === 'deny' || lower === 'drop' || lower === 'reject' || lower === 'block') return 'deny'
  return 'info'
}

export function filterResultItems(items: UnifiedResultItem[], query: string, category: string): UnifiedResultItem[] {
  const q = query.trim().toLowerCase()
  return items.filter((item) => {
    if (category && item.category !== category) return false
    if (!q) return true
    return (
      item.sourceName.toLowerCase().includes(q)
      || item.targetName.toLowerCase().includes(q)
      || item.category.toLowerCase().includes(q)
      || item.detail.toLowerCase().includes(q)
      || (item.scope?.toLowerCase().includes(q) ?? false)
    )
  })
}

/** Presentation only: do not promote operation labels into success verdicts. */
export function migrationStatusTone(value: string, disposition = ''): 'neutral' | 'muted' | 'warn' | 'deny' {
  const status = value.trim().toLowerCase().replace(/[_-]+/g, ' ')
  const technical = disposition.trim().toLowerCase().replace(/[_-]+/g, ' ')
  if (['reference only', 'disabled', 'disable', 'skipped', 'skip', 'no changes', 'not reported', '—'].includes(status)) return 'muted'
  if (['unsupported', 'blocked', 'block', 'failed', 'error', 'invalid'].includes(status) || ['unsupported', 'blocked', 'block', 'failed', 'error'].includes(technical)) return 'deny'
  if (['needs input', 'needs mapping', 'missing', 'manual', 'partial', 'partial candidate', 'conflict', 'pending', 'review'].includes(status)) return 'warn'
  return 'neutral'
}
