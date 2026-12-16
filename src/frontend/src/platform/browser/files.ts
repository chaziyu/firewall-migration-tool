import type { SaveBlobResult } from '../contracts'

export function downloadBlobInBrowser(blob: Blob, filename: string): SaveBlobResult {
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
