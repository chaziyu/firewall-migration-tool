import type { SourceEvidence } from '../../storage/workspaceTypes'

export type QuickSearchTarget = { section: string; id: string }

export function isQuickSearchTarget(value: unknown): value is QuickSearchTarget {
  if (!value || typeof value !== 'object') return false
  const target = value as Partial<QuickSearchTarget>
  return typeof target.section === 'string' && typeof target.id === 'string' && Boolean(target.id)
}

export function openQuickSearchTarget(source: SourceEvidence, target: QuickSearchTarget) {
  window.dispatchEvent(new CustomEvent('fwmigrate:quick-search-target', { detail: { source, target } }))
}

export function matchesReportTarget(row: Record<string, unknown>, id: string, vendor: string | undefined) {
  return row.object_id === id || (vendor === 'cisco_ftd' &&
    ([row.source_id, row.rule_id, row.route_id].some(value => value === id) ||
      (Array.isArray(row.source_ids) && row.source_ids.includes(id))))
}
