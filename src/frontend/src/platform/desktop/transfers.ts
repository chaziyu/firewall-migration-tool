import type { DesktopTransferResult } from './contracts'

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
