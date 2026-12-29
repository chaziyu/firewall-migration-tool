import { getDesktopApi, isDesktopApp } from '../../platform/desktop/bridge'
import { postJson, RequestError } from '../../api/client'
import type { SourcePreviewData } from './types'
import { browserArchiveRuntime, mountBrowserArchive, withBrowserArchiveProgress } from './browserArchive'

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
  profile_scope?: 'METADATA_ONLY' | 'CATALOG_ONLY'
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

export type FmcProgress = (stage: string, fraction: number | null) => void

async function withOperation<T>(signal: AbortSignal | undefined, progress: FmcProgress | undefined,
  run: (headers: Record<string, string>) => Promise<T>): Promise<T> {
  const { operation_id: id } = await postJson<{ operation_id: string }>('/api/fmc-backup/operation', {})
  const url = '/api/fmc-backup/operation/' + encodeURIComponent(id)
  const cancel = () => { void fetch(url, { method: 'DELETE' }).catch(() => {}) }
  signal?.addEventListener('abort', cancel, { once: true })
  let polling = false
  let finished = false
  const timer = setInterval(() => {
    if (polling || finished) return
    polling = true
    void fetch(url, { cache: 'no-store' }).then(async response => {
      if (!response.ok || finished) return
      const state = await response.json()
      if (!finished) progress?.(state.stage, state.fraction)
    }).catch(() => {}).finally(() => { polling = false })
  }, 750)
  try {
    if (signal?.aborted) throw new DOMException('Cancelled', 'AbortError')
    return await run({ 'X-FMC-Operation': id })
  } finally {
    finished = true
    clearInterval(timer)
    signal?.removeEventListener('abort', cancel)
    await fetch(url, { method: 'DELETE' }).catch(() => {})
  }
}

export async function openNativeFmcBackup(fileToken: string, signal?: AbortSignal, progress?: FmcProgress) {
  return withOperation(signal, progress, async headers => {
    const response = await fetch('/api/fmc-backup/open-local', {
      method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ file_token: fileToken }),
    })
    const data = await response.json().catch(() => null)
    if (!response.ok || !data || data.success !== true) throw new RequestError(data, response.status)
    return data as FmcBackupCatalog
  })
}

export async function uploadFmcBackup(file: File, signal?: AbortSignal, progress?: FmcProgress): Promise<FmcBackupCatalog> {
  if (browserArchiveRuntime) return withBrowserArchiveProgress(progress, headers => mountBrowserArchive<FmcBackupCatalog>(file, 'fmc', signal, headers))
  const register = getDesktopApi()?.register_archive
  if (register) {
    progress?.('indexing', null)
    const token = await register(file, 'fmc')
    if (signal?.aborted) throw new DOMException('Cancelled', 'AbortError')
    if (token) return openNativeFmcBackup(token, signal, progress)
  }
  progress?.('uploading', null)
  return withOperation(signal, progress, async operationHeaders => {
    // WebView2 buffers intercepted request bodies before the local server sees them.
    const chunkSize = isDesktopApp() ? 32 * 1024 * 1024 : file.size
    let uploadId: string | undefined
    try {
      for (let offset = 0; offset < file.size; offset += chunkSize) {
        if (signal?.aborted) throw new DOMException('Cancelled', 'AbortError')
        const end = Math.min(offset + chunkSize, file.size)
        const headers: Record<string, string> = { ...operationHeaders, 'Content-Type': 'application/octet-stream' }
        if (file.size > chunkSize) {
          headers['X-FMC-Total'] = String(file.size)
          headers['X-FMC-Offset'] = String(offset)
          if (uploadId) headers['X-FMC-Upload'] = uploadId
        }
        // Wait for the server's cooperative cancellation response, so a
        // completed catalog can still be deleted by a stale caller.
        const response = await fetch('/api/fmc-backup/upload', {
          method: 'POST', headers, body: file.size > chunkSize ? file.slice(offset, end) : file,
        })
        const data = await response.json().catch(() => null)
        if (!response.ok || !data || data.success !== true) throw new RequestError(data, response.status)
        if (end === file.size && data.backup_id) return data as FmcBackupCatalog
        if (!data.upload_id || data.next_offset !== end) throw new Error('Unexpected FMC upload response.')
        uploadId = data.upload_id
      }
      throw new Error('The FMC backup is empty or incomplete.')
    } catch (cause) {
      if (uploadId) await deleteFmcBackup(uploadId).catch(() => {})
      throw cause
    }
  })
}

export async function selectFmcBackupRevision(backupId: string, archiveId: string, revision: string, cliMember?: string, signal?: AbortSignal, progress?: FmcProgress) {
  if (browserArchiveRuntime) {
    return withBrowserArchiveProgress(progress, async headers => {
      const response = await fetch('/api/fmc-backup/select', {
        method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, signal,
        body: JSON.stringify({ backup_id: backupId, archive_id: archiveId, revision, cli_member: cliMember }),
      })
      const data = await response.json().catch(() => null)
      if (!response.ok || !data || data.success === false) throw new RequestError(data, response.status)
      return data as SourcePreviewData
    })
  }
  return withOperation(signal, progress, async headers => {
    const response = await fetch('/api/fmc-backup/select', {
      method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ backup_id: backupId, archive_id: archiveId, revision, cli_member: cliMember }),
    })
    const data = await response.json().catch(() => null)
    if (!response.ok || !data || data.success !== true) throw new RequestError(data, response.status)
    return data as SourcePreviewData
  })
}

export async function deleteFmcBackup(backupId: string) {
  await fetch('/api/fmc-backup/' + encodeURIComponent(backupId), { method: 'DELETE' })
}
