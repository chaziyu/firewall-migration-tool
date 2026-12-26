import type { DraftRow } from './types'

export const draftRowKey = (row: DraftRow) => row.decision_key || row.group_key!

export function draftDependencies(rows: DraftRow[] | Map<string, DraftRow>, keys: string[], approvedItems: string[] = []): string[] {
  const byKey = rows instanceof Map ? rows : new Map(rows.map((row) => [draftRowKey(row), row]))
  const approved = new Set(approvedItems)
  const result = new Set(keys)
  for (const key of result) for (const parent of byKey.get(key)?.dependencies || []) {
    const row = byKey.get(parent)
    if (row && !row.approved && !approved.has(row.item_key || row.decision_key || '')) result.add(parent)
  }
  return [...result]
}

function blockedDraftKeys(rows: DraftRow[], approvedItems: string[] = []): { blocked: Set<string>; approved: Set<string> } {
  const approved = new Set(approvedItems)
  const byKey = new Map(rows.map((row) => [draftRowKey(row), row]))
  const blocked = new Set<string>()
  const children = new Map<string, string[]>()
  for (const row of rows) {
    const key = draftRowKey(row)
    if (row.approved || approved.has(row.item_key || row.decision_key || '')) continue
    if (row.status !== 'READY') blocked.add(key)
    for (const parent of row.dependencies) {
      if (!byKey.has(parent)) blocked.add(key)
      const dependents = children.get(parent) ?? []
      dependents.push(key)
      children.set(parent, dependents)
    }
  }
  for (const key of blocked) for (const child of children.get(key) ?? []) blocked.add(child)
  return { blocked, approved }
}

export function readyConfigurationKeys(rows: DraftRow[], approvedItems: string[] = []): string[] {
  const { blocked, approved } = blockedDraftKeys(rows, approvedItems)
  return rows.filter((row) => !row.decision_key && !blocked.has(draftRowKey(row))
    && !row.approved && !approved.has(row.item_key || '')).map(draftRowKey)
}

export function readyDecisionKeys(rows: DraftRow[], approvedItems: string[] = []): string[] {
  const { blocked, approved } = blockedDraftKeys(rows, approvedItems)
  return rows.filter((row) => Boolean(row.decision_key) && !blocked.has(draftRowKey(row))
    && !row.approved && !approved.has(row.decision_key || '')).map(draftRowKey)
}
