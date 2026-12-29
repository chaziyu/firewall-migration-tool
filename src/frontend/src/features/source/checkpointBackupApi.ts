import { getDesktopApi } from '../../platform/desktop/bridge'
import { RequestError } from '../../api/client'
import type { SourcePreviewData } from './types'

export const CHECKPOINT_BACKUP_MAX_BYTES = 512 * 1024 ** 2

export function isCheckpointBackupArchive(filename: string): boolean {
  return /(?:\.zip|\.tgz|\.tar\.gz)$/i.test(filename)
}

export async function openNativeCheckpointBackup(fileToken: string, signal?: AbortSignal): Promise<SourcePreviewData> {
  const response = await fetch('/api/checkpoint-backup/open-local', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ file_token: fileToken }),
    signal,
  })
  const data = await response.json().catch(() => null)
  if (!response.ok || !data || data.success !== true) throw new RequestError(data, response.status)
  return data as SourcePreviewData
}

export async function uploadCheckpointBackup(file: File, signal?: AbortSignal): Promise<SourcePreviewData> {
  const register = getDesktopApi()?.register_archive
  if (register && import.meta.env?.VITE_BROWSER_RUNTIME !== '1') {
    const token = await register(file, 'checkpoint')
    if (signal?.aborted) throw new DOMException('Cancelled', 'AbortError')
    if (token) return openNativeCheckpointBackup(token, signal)
  }
  const response = await fetch('/api/checkpoint-backup/upload', {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream', 'X-Source-Filename': encodeURIComponent(file.name) },
    body: file,
    signal,
  })
  const data = await response.json().catch(() => null)
  if (!response.ok || !data || data.success !== true) throw new RequestError(data, response.status)
  return data as SourcePreviewData
}
