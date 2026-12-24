import { RequestError } from '../../api/client'
import type { SourcePreviewData } from './types'

export const CHECKPOINT_BACKUP_MAX_BYTES = 512 * 1024 ** 2

export function isCheckpointBackupArchive(filename: string): boolean {
  return /(?:\.zip|\.tgz|\.tar\.gz)$/i.test(filename)
}

export async function uploadCheckpointBackup(file: File, signal?: AbortSignal): Promise<SourcePreviewData> {
  const response = await fetch('/api/checkpoint-backup/upload', {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: file,
    signal,
  })
  const data = await response.json().catch(() => null)
  if (!response.ok || !data || data.success !== true) throw new RequestError(data, response.status)
  return data as SourcePreviewData
}
