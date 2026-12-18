import { postJson, RequestError } from '../../api/client'
import type { SourcePreviewData } from './types'
import { browserArchiveRuntime, mountBrowserArchive } from './browserArchive'

export const FMC_BACKUP_MAX_BYTES = 4 * 1024 ** 3

export type FmcBackupRevision = {
  archive_id: string
  revision: string
  has_deployment: boolean
  has_manifest_candidate: boolean
  deployment_verified: boolean
  cli_candidates: string[]
  hostname_candidate?: string | null
  device_name?: string | null
  management_ip?: string | null
  model?: string | null
  firmware?: string | null
  identity_source?: string
  snapshot_epoch_ms?: number | null
  profile_status?: string
  source_objects?: number
  source_rules?: number
  source_services?: number
  mapped_objects?: number
  mapped_rules?: number
  mapped_services?: number
  recommended_cli?: string | null
  cli_selection?: string
  device_uuid_candidate?: string | null
  device_identity_status?: string
  archived_ha_membership?: { primary_uuid: string; secondary_uuids: string[] } | null
}

export type FmcBackupCatalog = {
  backup_id: string
  archive_groups: number
  revisions: FmcBackupRevision[]
}

export async function uploadFmcBackup(file: File, signal?: AbortSignal): Promise<FmcBackupCatalog> {
  if (browserArchiveRuntime) return mountBrowserArchive<FmcBackupCatalog>(file, 'fmc', signal)
  // Pass the File directly, rather than reading it into an ArrayBuffer or
  // using the desktop bridge's full-blob transfer.
  const response = await fetch('/api/fmc-backup/upload', {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: file,
  })
  const data = await response.json().catch(() => null)
  if (!response.ok || !data || data.success !== true) throw new RequestError(data, response.status)
  return data as FmcBackupCatalog
}

export async function selectFmcBackupRevision(backupId: string, archiveId: string, revision: string, cliMember?: string, signal?: AbortSignal) {
  if (browserArchiveRuntime && signal) {
    const response = await fetch('/api/fmc-backup/select', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, signal,
      body: JSON.stringify({ backup_id: backupId, archive_id: archiveId, revision, cli_member: cliMember }),
    })
    const data = await response.json().catch(() => null)
    if (!response.ok || !data || data.success === false) throw new RequestError(data, response.status)
    return data as SourcePreviewData
  }
  return postJson<SourcePreviewData>('/api/fmc-backup/select', {
    backup_id: backupId, archive_id: archiveId, revision, cli_member: cliMember,
  })
}

export async function deleteFmcBackup(backupId: string) {
  await fetch('/api/fmc-backup/' + encodeURIComponent(backupId), { method: 'DELETE' })
}
