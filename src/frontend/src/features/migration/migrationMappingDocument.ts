import type { UnifiedMatchField } from './adapters/contracts'

const PORTABLE_ROLES = new Set(['target_interface', 'target_zone', 'nameif', 'security_level', 'unit'])
function portable(field: UnifiedMatchField): boolean {
  return field.groupKind === 'mapping' && PORTABLE_ROLES.has(field.fieldRole ?? '') &&
    !/(password|secret|credential|token|private.?key|psk)/i.test(field.key) &&
    !field.key.split('.').some((part) => ['__proto__', 'constructor', 'prototype'].includes(part))
}

/** A proposal file, not a signed design, approval, source config or target snapshot. */
export function buildMappingDocument(pairId: string, fields: UnifiedMatchField[], values: Record<string, string>): string {
  const mappings = Object.fromEntries(fields.filter(portable).flatMap((field) => {
    const value = values[field.key]?.trim()
    return value ? [[field.key, value]] : []
  }))
  return JSON.stringify({ format: 'fwmigrate-mapping-proposals', version: 1, pair_id: pairId, mappings }, null, 2) + '\n'
}

export function importMappingDocument(text: string, pairId: string, fields: UnifiedMatchField[]): { values: Record<string, string>; ignored: number } {
  if (text.length > 1024 * 1024) throw new Error('Mapping file exceeds 1 MiB')
  const document: unknown = JSON.parse(text)
  if (!document || typeof document !== 'object' || Array.isArray(document)) throw new Error('Invalid mapping proposal document')
  const row = document as Record<string, unknown>
  if (row.format !== 'fwmigrate-mapping-proposals' || row.version !== 1 || row.pair_id !== pairId ||
      !row.mappings || typeof row.mappings !== 'object' || Array.isArray(row.mappings)) throw new Error('Mapping file belongs to a different pair or format')
  const allowed = new Map(fields.filter(portable).map((field) => [field.key, field]))
  const accepted: Array<[string, string]> = []
  let ignored = 0
  for (const [key, value] of Object.entries(row.mappings)) {
    const field = allowed.get(key)
    if (!field || typeof value !== 'string' || !value.trim() || value.length > 256 || value.includes('\0') || /[\r\n]/.test(value) ||
        (field.choices?.length && !field.choices.includes(value.trim()))) { ignored++; continue }
    accepted.push([key, value.trim()])
  }
  return { values: Object.fromEntries(accepted), ignored }
}
