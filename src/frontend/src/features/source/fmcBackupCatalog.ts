import type { FmcBackupRevision } from './fmcBackupApi'

export function available(row: FmcBackupRevision) {
  if (row.profile_scope === 'CATALOG_ONLY') return row.has_deployment
  if (row.profile_scope === 'METADATA_ONLY') {
    return (row.source_objects ?? 0) + (row.source_rules ?? 0) + (row.source_services ?? 0) > 0 || Boolean(row.recommended_cli)
  }
  return (row.mapped_objects ?? 0) + (row.mapped_rules ?? 0) + (row.mapped_services ?? 0) > 0 || Boolean(row.recommended_cli)
}

export function recommended(rows: FmcBackupRevision[]) {
  const sorted = [...rows].sort((a, b) => (b.snapshot_epoch_ms ?? 0) - (a.snapshot_epoch_ms ?? 0)
    || b.revision.localeCompare(a.revision, undefined, { numeric: true }))
  return sorted.find(row => row.has_deployment && available(row))
    ?? sorted.find(row => row.has_deployment) ?? sorted[0]
}

// Group only when every uniquely identified candidate corroborates the same archived membership.
export function archivedHaGroups(rows: FmcBackupRevision[]) {
  const byUuid = new Map<string, FmcBackupRevision[]>()
  for (const row of rows) {
    if (!row.device_uuid_candidate) continue
    const matches = byUuid.get(row.device_uuid_candidate) ?? []
    matches.push(row)
    byUuid.set(row.device_uuid_candidate, matches)
  }
  const groups = new Map<string, FmcBackupRevision[]>()
  for (const row of rows) {
    const membership = row.archived_ha_membership
    if (!membership || !row.device_uuid_candidate) continue
    const ids = [membership.primary_uuid, ...membership.secondary_uuids]
    if (!ids.includes(row.device_uuid_candidate) || new Set(ids).size !== ids.length) continue
    const members = ids.map(id => byUuid.get(id))
    if (members.some(matches => matches?.length !== 1 || matches[0].device_identity_status !== 'CANDIDATE')) continue
    const resolved = members.map(matches => matches![0])
    const signature = (value: NonNullable<FmcBackupRevision['archived_ha_membership']>) =>
      JSON.stringify([value.primary_uuid, [...value.secondary_uuids].sort()])
    if (!resolved.every(member => member.archived_ha_membership &&
      signature(member.archived_ha_membership) === signature(membership))) continue
    groups.set(membership.primary_uuid, resolved)
  }
  return groups
}

