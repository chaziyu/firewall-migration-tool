export interface DesktopSaveResult {
  saved: boolean
  cancelled?: boolean
  path?: string
  filename?: string
  error?: string
}

export interface DesktopOpenResult {
  selected: boolean
  cancelled?: boolean
  filename?: string
  content_base64?: string
  error?: string
}

export interface PyWebViewApi {
  download_file?: (filename: string, contentBase64: string) => Promise<DesktopSaveResult>
  save_file?: (filename: string, contentBase64: string) => Promise<DesktopSaveResult>
  open_file?: (accept?: string) => Promise<DesktopOpenResult>
}

declare global {
  interface Window {
    pywebview?: {
      api?: PyWebViewApi
    }
  }
}

export function getDesktopApi(): PyWebViewApi | undefined {
  return typeof window !== 'undefined' ? window.pywebview?.api : undefined
}

async function blobToBase64(blob: Blob): Promise<string> {
  const bytes = new Uint8Array(await blob.arrayBuffer())
  const chunks: string[] = []
  const chunkSize = 0x8000
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + chunkSize)))
  }
  return btoa(chunks.join(''))
}

export async function saveBlobWithFallback(
  blob: Blob,
  filename: string,
): Promise<{ status: 'saved' | 'cancelled' | 'downloaded'; filename: string; path?: string }> {
  const api = getDesktopApi()
  if (api?.download_file || api?.save_file) {
    const contentBase64 = await blobToBase64(blob)
    const result = api.download_file
      ? await api.download_file(filename, contentBase64)
      : await api.save_file!(filename, contentBase64)
    if (result?.cancelled) return { status: 'cancelled', filename }
    if (!result?.saved) throw new Error(result?.error || 'Could not save file')
    return {
      status: 'saved',
      filename: result.filename || filename,
      ...(result.path ? { path: result.path } : {}),
    }
  }

  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.append(link)
  try {
    link.click()
  } finally {
    link.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return { status: 'downloaded', filename }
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
  if (!result?.selected || !result.filename || typeof result.content_base64 !== 'string') {
    throw new Error(result?.error || 'Could not open file')
  }
  return new File([base64ToBytes(result.content_base64)], result.filename)
}
