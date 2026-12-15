import type { DesktopTransferResult } from './contracts'

export type DesktopArtifact = DesktopTransferResult & { filename: string; mimetype: string }
export type ExportDownload = Blob | DesktopArtifact

export async function discardTransfer(token: string): Promise<void> {
  await fetch(`/_desktop_transfer/${token}`, { method: 'DELETE', credentials: 'same-origin' }).catch(() => {})
}

export async function readDesktopArtifact(response: Response, types?: readonly string[]): Promise<DesktopArtifact> {
  const data = await response.json() as DesktopArtifact
  if (typeof data?.token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(data.token)) {
    throw new Error('Invalid desktop transfer token')
  }
  if (!Number.isSafeInteger(data.size) || data.size <= 0 || typeof data.filename !== 'string' ||
      !data.filename || typeof data.mimetype !== 'string' || (types && !types.includes(data.mimetype))) {
    await discardTransfer(data.token)
    throw new Error('Invalid desktop export metadata')
  }
  return data
}

export async function blobToBase64(blob: Blob): Promise<string> {
  const bytes = new Uint8Array(await blob.arrayBuffer())
  const chunks: string[] = []
  const chunkSize = 0x8000
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + chunkSize)))
  }
  return btoa(chunks.join(''))
}

export function stageDesktopTransfer(blob: Blob): Promise<DesktopTransferResult> {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest()
    request.open('POST', '/_desktop_transfer/register')
    request.responseType = 'json'
    request.setRequestHeader('Content-Type', 'application/octet-stream')
    request.onload = () => {
      const result = request.response as Partial<DesktopTransferResult> | null
      if (request.status < 200 || request.status >= 300 || !result || typeof result.token !== 'string') {
        reject(new Error(result?.error || 'Could not stage desktop export'))
        return
      }
      resolve({ token: result.token, size: Number(result.size) })
    }
    request.onerror = () => reject(new Error('Could not stage desktop export'))
    request.onabort = () => reject(new DOMException('Desktop export cancelled', 'AbortError'))
    request.send(blob)
  })
}
