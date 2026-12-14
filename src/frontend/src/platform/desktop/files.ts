import { downloadBlobInBrowser } from '../browser/files'
import type { SaveBlobResult } from '../contracts'
import { getDesktopApi } from './bridge'
import { blobToBase64, stageDesktopTransfer } from './transfers'

export async function saveBlobWithFallback(
  blob: Blob,
  filename: string,
): Promise<SaveBlobResult> {
  const api = getDesktopApi()
  if (api?.save_transfer) {
    const transfer = await stageDesktopTransfer(blob)
    const result = await api.save_transfer(transfer.token, filename)
    if (result?.cancelled) return { status: 'cancelled', filename }
    if (!result?.saved) throw new Error(result?.error || 'Could not save file')
    return {
      status: 'saved',
      filename: result.filename || filename,
      ...(result.path ? { path: result.path } : {}),
    }
  }
  if (api?.save_file || api?.download_file) {
    const contentBase64 = await blobToBase64(blob)
    const result = api.save_file
      ? await api.save_file(filename, contentBase64)
      : await api.download_file!(filename, contentBase64)
    if (result?.cancelled) return { status: 'cancelled', filename }
    if (!result?.saved) throw new Error(result?.error || 'Could not save file')
    return {
      status: 'saved',
      filename: result.filename || filename,
      ...(result.path ? { path: result.path } : {}),
    }
  }

  return downloadBlobInBrowser(blob, filename)
}

function base64ToBytes(contentBase64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(contentBase64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

export async function openFileWithDesktopApi(accept?: string): Promise<File | null> {
  const api = getDesktopApi()
  if (!api?.open_file) {
    throw new Error('Desktop file picker is not available')
  }
  const result = await api.open_file(accept ?? '')
  if (result?.cancelled) return null
  if (result?.selected && result.filename && typeof result.download_url === 'string' && result.download_url) {
    const response = await fetch(result.download_url, { credentials: 'same-origin' })
    if (!response.ok) {
      throw new Error('Could not read selected file')
    }
    const blob = await response.blob()
    return new File([blob], result.filename)
  }
  if (!result?.selected || !result.filename || typeof result.content_base64 !== 'string') {
    throw new Error(result?.error || 'Could not open file')
  }
  return new File([base64ToBytes(result.content_base64)], result.filename)
}
